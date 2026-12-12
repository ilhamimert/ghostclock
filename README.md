# GhostClock

ST 2110 yayın ağı için **pasif PTP/RTP zamanlama arıza tespit ve lokalizasyon sistemi**.
Tam mimari: [`docs/mimari.md`](docs/mimari.md) · kod haritası: [`docs/README.md`](docs/README.md).

> **Olgunluk:** yazılım birim/entegrasyon testleriyle ve WSL2'de gerçek çekirdek +
> gerçek `ptp4l` (yazılım zaman damgası) ile uçtan uca denendi. **Gerçek donanımda
> (PHC'li NIC, PTP switch) hiç denenmedi**; eşikler tasarım değeridir, sahada
> kalibre edilmeden üretim kararı için kullanılmamalıdır.

## Parçalar

| Crate | Görev | Platform |
|-------|-------|----------|
| `core/` | füzyon, durum makinesi, GM/mesaj/RTP analizi, kalibrasyon | her yer |
| `daemon/` → `ghostclockd` | eBPF probu, ptp4l (Tier 0/2), soket damgası (Tier 1), PHC izleme, Prometheus | Linux |
| `link/` | node / fabric → korelasyon: mTLS + satır-JSON, sertifika SAN = kimlik | her yer |
| `correlator/` → `ghostclock-correlator` | arıza konumu, olay tekilleştirme, öneri, denetim kaydı, webhook/OTLP | her yer |
| `fabric/` → `ghostclock-fabric` | switch syslog'unu fabric olayına çevirir ([`docs/fabric.md`](docs/fabric.md)) | her yer |

## Ne yapar

**Node ajanı** (arayüz / ST 2022-7 bacağı başına ayrı durum):

- PTP: offset (Tier 0/1/2), path delay, Sync PDV, sequence boşluğu, Sync/Announce kesilmesi.
- GM: clockClass, variance, timeTraceable, kimlik/öncelik değişimi. timeTraceable kaybı veya
  variance artışı tek başına en çok SUSPECT yapar.
- `ptp4l` `PORT_STATS_NP` / `PORT_SERVICE_STATS_NP` sayaçları ve zaman aşımları.
- Unicast: Signaling (REQUEST / GRANT / ret / CANCEL) sayımı.
- `phc2sys` izleme: PHC ile `CLOCK_REALTIME` farkı.
- RTP: kayıp, sırasızlık, akış kesilmesi, p99.9 PDV (essence sınıfı başına eşik), A/B skew.
- NORMAL → SUSPECT → DEGRADED → CRITICAL; CRITICAL tek metrikle tetiklenmez.

**Korelasyon:** GM / ortak yol · bir bacağın omurgası · switch · tek host · susan ajan;
fabric olayıyla açıklanan yol değişimini ve bakım penceresindeki olayları bastırır.

**Danışman:** yalnız öneri üretir. **Hiçbir switch'e / controller'a komut göndermez**;
GM/BMCA ayarlarına dokunan öneri yoktur. Kill-switch, change-freeze, güven, blast-radius
ve saatlik sınır kapıları öneriye işlenir. Her karar zincirli SHA-256 denetim kaydına yazılır.

## Kurulum (Ubuntu 22.04/24.04, kernel ≥ 6.1)

```bash
sudo apt install clang llvm libelf-dev libbpf-dev zlib1g-dev pkg-config build-essential \
     linux-tools-common linux-tools-$(uname -r) linuxptp
sudo groupadd --system ghostclock
sudo useradd --system --gid ghostclock --no-create-home ghostclock
make vmlinux && make all && sudo make install

# mTLS sertifikaları (ad = node_id)
scripts/gen-certs.sh ./tls correlator studio-a-rx-01
```

`make install` derlemez ve `/etc/ghostclock/*.toml` dosyalarını örneklerle **üzerine
yazar**. TLS anahtarları `root:ghostclock 0640` olmalıdır.

```bash
ghostclockd --config /etc/ghostclock/ghostclock.toml --check
ghostclock-correlator --config /etc/ghostclock/correlator.toml --check
ghostclock-fabric --config /etc/ghostclock/fabric.toml --check
ghostclock-correlator --verify-audit /var/lib/ghostclock/audit.jsonl
```

## Yapılandırma

Örnekler: [`deploy/ghostclock.toml`](deploy/ghostclock.toml),
[`deploy/correlator.toml`](deploy/correlator.toml), [`deploy/fabric.toml`](deploy/fabric.toml).
Aşağıdaki özelliklerin tümü kapalı gelir.

### Kalibrasyon (tek seferlik)

```bash
# varsayılan 72 saat; sonunda arayüz başına [thresholds] önerisi yazar
ghostclockd --config ghostclock.toml --calibrate esikler.toml
```

Öneri otomatik uygulanmaz; inceleyip config'e taşıyın. Süre dolmadan Ctrl-C de yazar.

### Sürekli (kayan pencereli) yeniden kalibrasyon

```toml
[recalibration]
enabled          = true
window_days      = 30
apply            = false   # false: yalnız recalibration-proposal.toml yazılır
max_raise_factor = 2.0
```

`apply = true` iken eşikler yalnız bellekte değişir, yapılandırılan değerin **altına
inmez** ve `max_raise_factor` katını aşmaz.

### Ham örnek kaydı

```toml
[storage]
enabled         = true
retention_hours = 168
```

Saatlik dönen `samples-YYYYMMDDTHH.jsonl` dosyaları. Kalıcı depoya aktarmak için
[`deploy/otel-collector.yaml`](deploy/otel-collector.yaml) örneğine bakın.

### phc2sys izleme

```toml
[[interfaces]]
name = "ens1f0"
leg  = "a"
phc  = "/dev/ptp0"

[phc]
utc_offset_s = 37          # PHC (TAI) - UTC
```

`/dev/ptp*` varsayılan olarak yalnız root'a açıktır:
[`deploy/99-ghostclock-ptp.rules`](deploy/99-ghostclock-ptp.rules) gerekir.

### eBPF bütünlüğü

`ghostclockd --bpf-hash` çıktısını `bpf_sha256 = "..."` olarak sabitlerseniz, gömülü nesne
farklıysa ajan başlamaz. Yüklenen programın etiketi `ghostclock_bpf_info` metriğindedir
(`bpftool prog show` ile karşılaştırın).

### Webhook, OTLP ve bakım pencereleri

```toml
# correlator.toml
[[notify.webhooks]]
name             = "noc"
url              = "https://noc.example.net/hooks/ghostclock"
ca               = "/etc/ghostclock/tls/noc-ca.pem"
hmac_secret_file = "/etc/ghostclock/secrets/noc.hmac"

[otlp]
endpoint = "http://127.0.0.1:4318"

[[maintenance]]
name   = "gece-bakimi"
scope  = ["leaf-a1"]
weekly = { days = ["sun"], start = "01:00", end = "03:00" }
```

Şema, imza doğrulama, yeniden deneme ve kapsam kuralı:
[`docs/northbound.md`](docs/northbound.md).

## Gözlemlenebilirlik

| Dosya | İçerik |
|-------|--------|
| [`deploy/prometheus-rules.yml`](deploy/prometheus-rules.yml) | alarm kuralları |
| [`deploy/grafana/ghostclock.json`](deploy/grafana/ghostclock.json) | Grafana panosu ([`provisioning.yaml`](deploy/grafana/provisioning.yaml)) |
| [`deploy/otel-collector.yaml`](deploy/otel-collector.yaml) | collector örneği (log + örnek dosyası + metrik) |

Metrikler: ajan `:9975`, korelasyon `127.0.0.1:9980`, toplayıcı isteğe bağlı.

- Unicast sayaçları TC ingress'ten gelir: **REQUEST sayıları GM tarafındaki, GRANT
  sayıları istemci tarafındaki** düğümde görünür. Normal bir istemci düğümünde
  `ghostclock_ptp_unicast_requests_total` 0 kalır.
- `ptp4l` sayaçları farklar halinde biriktirilip Prometheus sayacı olarak sunulur;
  `ptp4l` yeniden başlasa da sayaç geriye gitmez.

## Güvenlik ve emniyet

- **Switch'lere veya GM'e hiçbir yazma yoktur.** Webhook ve OTLP opt-in'dir; alıcı
  önerileri otomatik uygulamamalıdır.
- Ajan root değildir; yalnız gerekli yetenekleri alır (`deploy/ghostclock.service`).
- Servis `StateDirectoryMode=0750` ve `UMask=0027` kullanır: ham örnekleri okuyacak
  toplayıcının kullanıcısı `ghostclock` grubunda olmalıdır.
- **UDP syslog taklit edilebilir**: toplayıcının portunu güvenlik duvarıyla switch
  adreslerine kısıtlayın. Fabric bastırması olayın açılışından en çok 30 s sürer.
- `ghostclock-fabric send` için 0 çıkış kodu "teslim edildi" demektir, "işlendi" değil.

## Test

```bash
make test                 # her platformda: core + link + correlator + fabric
make clippy               # yalnız Linux (daemon dahil)
make check-assets         # pano / kural / collector metrik adları
```

Linux/WSL2 uçtan uca testleri (önce `make vmlinux`; çoğu `sudo` ister, **birer birer**
çalıştırın):

```bash
make wsl-quickcheck wsl-selftest wsl-ptp-test
make wsl-tier0-test wsl-tier0-reconnect-test wsl-tier1-test
make wsl-unicast-test wsl-phc-test wsl-recal-storage-test wsl-bpf-integrity-test
make wsl-rtp-test wsl-l2-test wsl-northbound-test wsl-fabric-test
```

Eski betiklerin bir kısmı başarısız kontrolde de 0 ile çıkar; çıktıda `[FAIL]` arayın.

WSL2'de: `bpftool` paket sarmalayıcısı WSL çekirdeğini bulamaz; betikler gerçek ikiliyi
arar. `/mnt/...` altında derlemek yavaştır; `bash scripts/wsl-sync-run.sh <kopya-adı>
<komut>` repoyu WSL ev dizinine eşitleyip komutu orada kilit altında çalıştırır.

CI (`.github/workflows/ci.yml`) platform bağımsız crate'leri, daemon derlemesini ve
varlık denetimlerini koşar; `wsl-*` testlerini **koşmaz**.

## Bilinen sınırlar

### Donanım gerektirir (hiç doğrulanmadı)

- ns mertebesi offset / asimetri doğruluğu.
- Donanım RX zaman damgası, donanımlı Tier 1 yolu ve NIC başına `hwts_filter full`.
  Yazılım damgalı Tier 1 offset'i loglanır ama **füzyona katılmaz**. Tek kaynakla
  (yalnız Tier 0) güven 0.6 kalır; CRITICAL için ≥ 0.8, yani ikinci bir katman gerekir.
- `phc2sys` ile disipline edilen gerçek NIC PHC'si, TAI/UTC (37 s) varsayımı dahil.
  Yalnız Hyper-V `/dev/ptp0` sınandı. Okuma `clock_gettime` sarmalamasıyla µs
  düzeyindedir (`PTP_SYS_OFFSET_PRECISE` yok).
- Eşik ve ağırlıklar tasarım değeridir; kayan kalibrasyon yalnız yazılım damgası
  gürültüsüyle çalıştırıldı.
- Gerçek switch'lere karşı unicast PTP. Yalnız ilk Signaling TLV'si ayrıştırılır;
  çok TLV'li iletiler kısmen sayılır.
- `deploy/fabric.toml` içindeki üretici syslog ifadeleri örnektir.

### Sınanmadı veya dolaylı sınandı

- systemd unit'leri ve udev kuralı gerçek bir kurulumda hiç çalıştırılmadı.
- Grafana çizimi (yalnız JSON geçerliliği ve metrik adları denetlendi).
- Gerçek bir OpenTelemetry Collector ve gerçek bir webhook alıcısıyla teslim.
- En düşük desteklenen Rust sürümü belirlenmedi; güncel kararlı Rust kullanın
  (commit'li `Cargo.lock` 1.75 ile derlenmez).

### Davranış sınırları

- Unicast kipte **Tier 1 ölçümü yoktur** (bilinçli: soket yalnız multicast grubuna
  bağlanır ki `ptp4l`'in unicast paketleri çalınmasın).
- Duvar saati sıçraması koruması:
  - ajan kapalıyken oluşan, saklama süresinden / pencereden **küçük** bir sıçrama yine
    eski veriyi sildirir;
  - saat hâlâ sıçramışken yeniden başlatmak örnek dosyalarını sildirebilir;
  - sıçrama sürdükçe silme yeniden başlatılana kadar kapalı kalır, **disk büyür**.
- Kullanımdan kaldırılan node, topolojiden çıkarılana kadar "susan ajan" olayı olarak
  kalır (bakım penceresiyle örtülebilir).

### Bilinçli olarak yapılmadı

| Konu | Gerekçe |
|------|---------|
| XDP-metadata yolu | değeri burada doğrulanamaz; verifier / link riski ve ikinci bir parser. `try_xdp_metadata` uyarıyla yok sayılır |
| BPF nesne imzalama | anahtar altyapısı yok, `libbpf-rs` 0.24'te imzalı yükleyici yok. Yerine özet sabitleme ve program etiketi. İkiliyi ve config'i birlikte değiştirebilen root'u **durdurmaz** |
| Switch / controller'a yazma | yalnız genel, opt-in, belgeli webhook |
| gNMI / NETCONF telemetrisi | ağır gRPC ve üreticiye özgü; syslog ve tek seferlik CLI var |
| Kafka ve kolonlu depo | OTel Collector üzerinden yönlendirilir |
| İstatistiksel mevsimsellik | yalnız planlı bakım pencereleri |
| `ghostclock_servo_state`, `ghostclock_freq_adjustment_ppb` (mimari §12.1) | kullanılan yönetim datasetlerinde temiz bir kaynak yok |
| `PTP_SYS_OFFSET_PRECISE` / `_EXTENDED` | `clock_gettime` sarmalaması 100 µs alarmı için yeterli |

## Lisans

`BSD-2-Clause OR GPL-2.0-only` — bkz. [`LICENSE`](LICENSE).
