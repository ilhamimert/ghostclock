# Kuzey yönü bildirim: webhook ve OTLP

Korelasyon servisi (`ghostclock-correlator`) olay ve önerileri dışarıya iki yolla
bildirebilir. İkisi de **opt-in**'dir; yapılandırılmazsa hiçbir veri gönderilmez.

> **GhostClock komut göndermez; alıcı otomatik uygulamamalı.**
> `recommendation` alanı bir insan için öneridir. `automation_eligible: true`
> yalnız "tanımlı kapılardan geçti" bilgisidir, uygulama talimatı değildir.
> GM / BMCA / priority ayarlarına dokunan hiçbir öneri üretilmez.

## Webhook

```toml
[[notify.webhooks]]
name               = "noc"                                   # zorunlu, benzersiz
url                = "https://noc.example.net/hooks/gc"      # http:// veya https://
ca                 = "/etc/ghostclock/tls/noc-ca.pem"        # https için zorunlu
hmac_secret_file   = "/etc/ghostclock/secrets/noc.hmac"      # isteğe bağlı
authorization_file = "/etc/ghostclock/secrets/noc.auth"      # isteğe bağlı
events             = ["opened", "updated", "resolved"]       # varsayılan: üçü de
include_suppressed = false                                   # bastırılmış olaylar
timeout_ms         = 5000                                    # tek deneme süresi
```

Gizli dosyalar tek satırdır (sondaki satır sonu atılır; boş veya çok satırlı
dosya reddedilir). `ghostclock-correlator --check` URL, CA ve gizli dosyaları
bağlantı kurmadan denetler. Dosyalar yalnız açılışta okunur; değiştirince
servisi yeniden başlatın.

### Başlıklar

| Başlık | Değer |
|---|---|
| `X-GhostClock-Event` | `incident.opened`, `incident.updated`, `incident.resolved` |
| `X-GhostClock-Timestamp` | gövdedeki `sent_unix_ms` ile aynı (Unix ms) |
| `X-GhostClock-Signature` | `sha256=<hex>` (yalnız `hmac_secret_file` varsa) |
| `Authorization` | `authorization_file` içeriği (yalnız varsa) |

### Gövde (`ghostclock.incident.v1`)

```json
{
  "schema": "ghostclock.incident.v1",
  "sent_unix_ms": 1700000000123,
  "change": "opened",
  "incident": {
    "id": 7,
    "suspect": { "kind": "switch", "location": "leaf-a1", "probability": 0.8 },
    "affected": ["studio-a-rx-01/A", "studio-a-rx-02/A"],
    "evidence": ["studio-a-rx-01/A DEGRADED offset=1500ns health=40 conf=0.90"],
    "worst_state": "Degraded",
    "min_confidence": 0.9,
    "suppressed": false,
    "fabric_explained": false
  },
  "recommendation": {
    "incident_id": 7,
    "action": "switch portları, QoS/kuyruk, IGMP/PIM ve PTP BC durumunu incele",
    "target": "leaf-a1",
    "automation_eligible": false,
    "blocked_by": ["otomasyon kapalı"]
  }
}
```

- `suspect.kind`: `grandmaster_or_common_path`, `leg_backbone`, `switch`, `host`,
  `agent_silent`.
- `worst_state`: `Healthy`, `Suspect`, `Degraded`, `Critical`.
- Fabric olayları taklit edilebildiği için bir olay, açılışından 30 s sonra
  artık `fabric_explained` sayılmaz.
- `suppressed` = `fabric_explained` veya bir bakım penceresi. Bakım varsa
  `incident.maintenance` alanında pencere adı bulunur; yoksa alan hiç yazılmaz.
- `recommendation`, `resolved` bildirimlerinde `null`'dur.
- `id` yalnız korelasyon servisinin **bir çalışması içinde** benzersizdir; yeniden
  başlatınca 1'den başlar. Alıcı, kimliği zaman bilgisiyle birlikte saklamalıdır.

### Hangi bildirim gider?

`events` listesinde olan ve (bastırılmışsa) `include_suppressed = true` olan
değişiklikler gönderilir. Bir istisna: alıcıya daha önce bildirilmiş bir olay
bastırılmış halde kapanırsa `resolved` yine gönderilir (alıcıda olay asılı
kalmasın). Bastırılmış açılan bir olay sonradan bastırmadan çıkarsa alıcı ilk kez
`updated` görür; bu yüzden alıcı `id` üzerinden "yoksa oluştur" yapmalı ve
`events` içinde `updated` bırakılmalıdır.

### İmza doğrulama

İmza = `HMAC-SHA256(gizli, "{X-GhostClock-Timestamp}.{ham gövde}")`. Gövdeyi
JSON olarak yeniden kodlamadan, gelen baytlarla doğrulayın:

```python
import hashlib
import hmac
import time


def verify(secret: bytes, headers: dict, body: bytes, max_age_s: int = 300) -> bool:
    ts = headers["X-GhostClock-Timestamp"]
    want = "sha256=" + hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    fresh = abs(time.time() - int(ts) / 1000) <= max_age_s
    return fresh and hmac.compare_digest(want, headers.get("X-GhostClock-Signature", ""))
```

`secret`, dosya içeriğinin sondaki satır sonu atılmış halidir.

## Teslim ve yeniden deneme

- Her alıcının ayrı kuyruğu vardır (webhook: 256, OTLP: 1024 kayıt). Kuyruk
  doluysa yeni bildirim **atılır** ve sayılır; korelasyon döngüsü asla beklemez.
- En çok 4 deneme; aralar 1 s, 2 s, 4 s. `408`, `429`, `5xx` ve bağlantı / zaman
  aşımı hataları yinelenir. Diğer `4xx` ve `3xx` yinelenmez.
- Yalnız `2xx` başarı sayılır. Yönlendirme izlenmez, proxy kullanılmaz, her istek
  ayrı bağlantıdır.
- Teslim "en iyi çaba"dır; kalıcı kuyruk yoktur. Kalıcı kayıt denetim dosyasıdır
  (`audit_log`), bildirimler ondan **sonra** gönderilir.
- SIGTERM / ctrl-c sonrası kuyrukların boşalması için en çok 5 sn beklenir.
- Yeniden deneme yinelenen teslime yol açabilir (yanıt kaybolursa); alıcı aynı
  `id` + `change` + `sent_unix_ms` üçlüsünü tekrar saymamalıdır.

Metrikler:

| Metrik | Anlamı |
|---|---|
| `ghostclock_notify_sent_total{webhook}` | 2xx alan bildirim |
| `ghostclock_notify_failures_total{webhook}` | denemeler tükendi / reddedildi |
| `ghostclock_notify_dropped_total{webhook}` | kuyruk dolu olduğu için atılan |
| `ghostclock_otlp_sent_records_total` | 2xx alan log kaydı |
| `ghostclock_otlp_dropped_records_total` | gönderilemeyen veya atılan kayıt |
| `ghostclock_incidents_open` / `_suppressed` | açık / bastırılmış olay sayısı |
| `ghostclock_fabric_events_total{source}` | kabul edilen fabric olayı |

## OTLP/HTTP logları

```toml
[otlp]
endpoint   = "http://127.0.0.1:4318"   # yol /v1/logs ile bitmiyorsa eklenir
# ca       = "/etc/ghostclock/tls/otel-ca.pem"   # https için zorunlu
timeout_ms = 5000
```

Yalnız **JSON kodlamalı OTLP/HTTP logları** gönderilir (gRPC ve protobuf yok;
node metrikleri Prometheus'ta kalır). Kayıtlar 100'lük gruplar halinde veya
saniyede bir gönderilir. `events` / `include_suppressed` süzgeci OTLP'ye
uygulanmaz: her değişiklik kaydedilir. Kimlik doğrulama başlığı desteklenmez;
toplayıcıyı yerelde veya yönetim ağında tutun.

`resource`: `service.name = "ghostclock-correlator"`, `service.version`.
`scope.name = "ghostclock.correlator"`.

| LogRecord alanı | İçerik |
|---|---|
| `timeUnixNano`, `observedTimeUnixNano` | ondalık **metin** |
| `severityNumber` / `severityText` | 9 INFO: kapandı veya bastırılmış; 17 ERROR: açık ve CRITICAL; diğerleri 13 WARN |
| `body.stringValue` | tek satır Türkçe özet |

| Öznitelik | Tür |
|---|---|
| `ghostclock.change` | string |
| `ghostclock.incident.id` | int |
| `ghostclock.suspect.kind`, `.location` | string |
| `ghostclock.suspect.probability` | double |
| `ghostclock.worst_state` | string (`DEGRADED`, `CRITICAL` ...) |
| `ghostclock.suppressed` | bool |
| `ghostclock.maintenance` | string (yalnız pencere varsa) |
| `ghostclock.affected` | string dizisi |
| `ghostclock.recommendation.action` | string (kapanışta yok) |
| `ghostclock.automation_eligible` | bool (kapanışta yok) |

## Bakım pencereleri

Planlı çalışmalar sırasında olayları bastırır. Zamanlar **UTC**'dir.

```toml
# Haftalık: her pazar 01:00-03:00, leaf-a1 altındaki her şey
[[maintenance]]
name   = "gece-bakimi"
scope  = ["leaf-a1"]
weekly = { days = ["sun"], start = "01:00", end = "03:00" }

# Tek seferlik
[[maintenance]]
name  = "spine-degisimi"
scope = ["spine-a"]
from  = "2027-03-01T22:00:00Z"
to    = "2027-03-02T02:00:00Z"
```

- Ya `weekly` ya da `from` + `to` verilir. Başlangıç dahil, bitiş hariçtir.
- `days`: `mon` ... `sun`. `end = "24:00"` gün sonudur. Gece yarısını aşan aralık
  iki ayrı pencere olarak yazılır.
- `scope`: switch id'leri (altındaki tüm node/bacaklar), node id'leri veya `"*"`.
  Yanlış yazılmış bir id hata vermez, yalnız hiçbir şeyi kapsamaz.
- Olay ancak etkilenen **her** node/bacak aynı pencerenin kapsamındaysa
  bastırılır. Yaprak switch bakımı, dışarıdaki node'ları da etkileyen bir olayı
  gizlemez.
- Pencere açılıp kapanınca açık olay için `updated` üretilir. Bastırılmış olaylar
  denetim kaydına yazılmaya devam eder, öneri "bakım penceresi" ile engellenir.
- Planlı pencerelerden başka mevsimsellik / istatistiksel model yoktur.

## Doğrulanmayanlar

Gerçek bir OpenTelemetry Collector ve gerçek bir NOC / controller alıcısı ile
sınanmadı. Doğrulama birim testleri ve yerel bir Python alıcısıyladır
(`scripts/wsl-northbound-test.sh`).
