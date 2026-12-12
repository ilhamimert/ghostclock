# GhostClock

ST 2110 yayın ağı için **pasif PTP/RTP zamanlama arıza tespit ve lokalizasyon sistemi**.
Tam mimari: [`docs/mimari.md`](docs/mimari.md).

> **Olgunluk:** yazılım Windows'ta birim/entegrasyon testleriyle ve WSL2'de gerçek
> çekirdek + gerçek `ptp4l` ile uçtan uca denendi. **Gerçek donanımda (PHC'li NIC,
> PTP switch) hiç denenmedi**; eşikler tasarım değeridir, sahada kalibre edilmeden
> üretim kararı için kullanılmamalıdır.

## Parçalar

| Crate | Görev | Platform |
|-------|-------|----------|
| `core/` | füzyon, durum makinesi, GM/mesaj/RTP analizi, kalibrasyon | her yer |
| `daemon/` → `ghostclockd` | eBPF probu, ptp4l (Tier 0/2), soket damgası (Tier 1), Prometheus | Linux |
| `link/` | node → korelasyon: mTLS + satır-JSON, sertifika SAN = `node_id` | her yer |
| `correlator/` → `ghostclock-correlator` | arıza konumu, olay tekilleştirme, öneri, denetim kaydı | her yer |

## Ne yapar

**Node ajanı** (arayüz/ST 2022-7 bacağı başına ayrı durum):
- PTP: offset (Tier 0/1/2), path delay, Sync PDV, sequence boşluğu, Sync/Announce kesilmesi.
- GM: clockClass, variance, timeTraceable, kimlik/öncelik değişimi.
- RTP: kayıp, sırasızlık, akış kesilmesi, p99.9 PDV (essence sınıfı başına eşik), A/B skew.
- NORMAL → SUSPECT → DEGRADED → CRITICAL; CRITICAL tek metrikle tetiklenmez.

**Korelasyon:** GM/ortak yol · bir bacağın omurgası · switch · tek host · susan ajan;
fabric olayıyla açıklanan yol değişimini bastırır.

**Danışman:** yalnız öneri üretir. **Hiçbir switch'e/controller'a komut göndermez**;
GM/BMCA ayarlarına dokunan öneri yoktur. Kill-switch, change-freeze, güven, blast-radius
ve saatlik sınır kapıları öneriye işlenir. Her karar zincirli SHA-256 denetim kaydına yazılır.

## Kurulum (Ubuntu 22.04/24.04, kernel ≥ 6.1)

```bash
sudo apt install clang llvm libelf-dev libbpf-dev pkg-config build-essential \
     linux-tools-common linux-tools-generic linuxptp
make vmlinux && make daemon correlator && sudo make install

# mTLS sertifikaları (ad = node_id)
scripts/gen-certs.sh ./tls correlator studio-a-rx-01
```

Yapılandırma: `deploy/ghostclock.toml`, `deploy/correlator.toml`. Servis kullanıcısı
(`ghostclock`) kurulumdan önce oluşturulmalı; TLS anahtarları `root:ghostclock 0640`.

```bash
ghostclockd --config /etc/ghostclock/ghostclock.toml --check
ghostclock-correlator --config /etc/ghostclock/correlator.toml --check
ghostclock-correlator --verify-audit /var/lib/ghostclock/audit.jsonl
```

### Kalibrasyon

```bash
# varsayılan 72 saat; sonunda arayüz başına [thresholds] önerisi yazar
ghostclockd --config ghostclock.toml --calibrate esikler.toml
```
Öneri otomatik uygulanmaz; inceleyip config'e taşıyın. Süre dolmadan Ctrl-C de yazar.

## Test

```bash
make test                 # her platformda: core + link + correlator
make clippy               # yalnız Linux (daemon dahil)
# Linux/WSL2, sudo gerekir:
make wsl-selftest wsl-ptp-test wsl-tier0-test wsl-tier0-reconnect-test \
     wsl-tier1-test wsl-rtp-test wsl-l2-test
```

WSL2'de: `bpftool` paket sarmalayıcısı WSL çekirdeğini bulamaz; betikler gerçek ikiliyi
arar. `/mnt/...` altında derlemek yavaştır, repoyu `~/gc` gibi bir yere kopyalayın.

## Bilinen sınırlar

**Donanım gerektirir (denenmedi):** ns mertebesi offset/asimetri doğruluğu; donanım zaman
damgası ve `hwts_filter full`. Yazılım damgalı Tier 1 offset'i loglanır ama **füzyona
katılmaz** (µs gürültü ve farklı saat alanı ölçümü "güvenilmez" yapardı). Tek kaynakla
(yalnız Tier 0) güven 0.6 kalır; CRITICAL için ≥ 0.8, yani ikinci bir katman gerekir.

**Uygulanmadı:** OTLP/Kafka çıkışı ve kolonlu ham veri deposu · XDP-metadata yolu ·
PTP Signaling/unicast ve `PORT_STATS_NP` parse · `phc2sys` izleme · bakım penceresi /
mevsimsellik bastırma · sürekli (rolling) rekalibrasyon · BPF obje imzalama · switch'e
otomatik müdahale (tesisin controller API'si bilinmeden yazılmamalı) · fabric olaylarını
toplayan bir toplayıcı (protokol hazır) · hazır pano (Grafana).
