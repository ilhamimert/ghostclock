# Fabric olay toplayıcısı (`ghostclock-fabric`)

Switch'lerin gönderdiği syslog satırlarını fabric olayına çevirip L2 korelasyonuna
iletir. Amaç, meşru yeniden yönlendirmeyi (ör. ECMP rehash) arızadan ayırmaktır
(`docs/mimari.md` §10.1).

```
switch --UDP syslog--> ghostclock-fabric --mTLS--> ghostclock-correlator
```

**Toplayıcı yalnız okur.** Switch'lere bağlanmaz, komut veya yapılandırma göndermez.

## Kurulum

1. Sertifika üretin. Sertifikanın SAN adı `source` değeriyle aynı olmalıdır:
   `scripts/gen-certs.sh <dizin> correlator fabric-collector`
2. `deploy/fabric.toml` dosyasını `/etc/ghostclock/fabric.toml` olarak kopyalayıp düzenleyin.
3. `correlator.toml` içinde adı yetkilendirin: `fabric_sources = ["fabric-collector"]`.
   Listede olmayan kaynağın olayları korelasyon tarafından yok sayılır.
4. Doğrulayın: `ghostclock-fabric --config /etc/ghostclock/fabric.toml --check`
5. `deploy/ghostclock-fabric.service` ile çalıştırın.

## Yapılandırma

| Anahtar | Varsayılan | Açıklama |
|---|---|---|
| `source` | zorunlu | Toplayıcının sertifika SAN adı |
| `listen_syslog` | `0.0.0.0:5514` | UDP dinleme adresi |
| `prometheus_listen` | kapalı | Ayarlanırsa metrikler burada sunulur |
| `dedupe_ms` | `5000` | Aynı (switch, kind) bu süre içinde bir kez iletilir |
| `[l2]` | zorunlu | `endpoint`, `server_name`, `ca`, `cert`, `key` |
| `[[switches]]` | en az bir | `id`, `addrs` (syslog kaynak IP'leri) |
| `[[rules]]` | en az bir | `contains`, `kind` (`[a-z0-9-]`, en çok 32 karakter) |

- **Switch kimlikleri, korelasyon topolojisindeki (`[[topology.switches]]`) `id`
  değerleriyle birebir aynı olmalıdır.** Aksi halde olay hiçbir node ile eşleşmez.
- Switch, syslog'un **kaynak IP adresinden** tanınır; satırdaki host adı kullanılmaz.
  Araya syslog rölesi konursa kaynak adres rölenin olur.
- Kurallar büyük/küçük harf duyarsız alt dize eşleşmesidir ve **ilk uyan kazanır**;
  dar kuralı geniş kuraldan önce yazın.
- `deploy/fabric.toml` içindeki üretici ifadeleri örnektir; gerçek switch çıktısıyla
  eşleştirilmemiştir, **sahada doğrulanmalıdır**.

## Korelasyon olayı nasıl kullanır

Korelasyon, bir olayı yalnızca etkilenen node'ların tek belirtisi yol gecikmesi
anomalisi ise (RTP bozulması veya GM değişimi yoksa) ve son 30 saniyede etkilenen
yol üzerindeki bir switch'ten fabric olayı geldiyse "fabric ile açıklanıyor" diye
bastırır. Karar switch kimliğine dayanır; `kind` kayıt ve metrik içindir.

## Elle / betikten olay gönderme

Planlı değişiklik yapan sistemler tek bir olay gönderebilir:

```
ghostclock-fabric --config /etc/ghostclock/fabric.toml send --switch leaf-a1 --kind planned-change
```

Üst süre sınırı 10 saniyedir. Protokolde uygulama düzeyinde onay yoktur: sıfır çıkış
kodu iletinin teslim edildiğini gösterir, **işlendiğini göstermez** (örneğin `source`
`fabric_sources` içinde değilse korelasyon olayı yok sayar; korelasyon günlüğüne bakın).

## Güvenlik

- **UDP syslog kaynak adresi taklit edilebilir (spoofing).** Sahte bir olay gerçek
  bir yol arızasının bastırılmasına yol açabilir. 5514/udp'yi güvenlik duvarıyla
  yalnız yönetim ağındaki switch adreslerine açın; `listen_syslog`'u mümkünse
  yönetim arayüzünün adresine bağlayın.
- Korelasyona giden hat mTLS'tir; sunucu, ileti kimliğinin istemci sertifikasıyla
  eşleştiğini doğrular.
- Servis ayrıcalıksız kullanıcıyla ve hiçbir Linux yeteneği olmadan çalışır.

## Metrikler

- `ghostclock_fabric_received_total`: alınan datagram
- `ghostclock_fabric_emitted_total{kind}`: kuyruğa alınan olay
- `ghostclock_fabric_dropped_total{reason}`: `unknown_source`, `no_rule`,
  `duplicate`, `queue_full`

## Sınırlar

- Yalnız UDP syslog; TCP/TLS syslog ve gNMI desteklenmez.
- 8 KiB'tan uzun datagramların yalnız baş kısmı değerlendirilir.
- Korelasyon erişilemezse olaylar bellekte bekler (en çok 1024); toplayıcı yeniden
  başlatılırsa bekleyenler kaybolur. Geç ulaşan olaya korelasyon varış zamanını verir.
