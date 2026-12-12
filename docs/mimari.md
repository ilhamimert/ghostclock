# GhostClock — ST 2110 Zamanlama Arıza Tespit ve Ön-Arıza Önleme Sistemi

> **Revizyon:** v2.3 · Bu doküman `silent_ghost_architecture.md` (v1 — "pasif eBPF PTP
> probu" fikri) tasarımının mühendislik açısından yeniden yazılmış halidir.
> v2.0→v2.2 farkları: bağımsız ölçüm için 4 katmanlı güven modeli (§3), kalibrasyon
> metodolojisi (§7), güvenlik/emniyet + FMEA (§11), veri/topoloji şeması (§10.2),
> eBPF byte-offset seviyesinde parse planı (§16), risk kaydı (§17), dürüst
> konumlandırma (§18). v2.3: 5 taban karar / referans yapılandırma (§0.5) — doküman
> artık site-özel girdi olmadan kendi kendine yeter.

---

## 0. Amaç, kapsam, kapsam-dışı

### 0.1 Amaç
ST 2110 tesisinde PTP zamanlaması bozulduğunda bunu **tespit etmek**, **topoloji
üzerinde lokalize etmek** ve operatöre (politika izin veriyorsa otomasyona)
**eyleme dönüştürülebilir, kanıtlı uyarı** vermek.

> **Dürüst ayrım — öngörü vs tespit:** *Kademeli* bozulmalar (GM holdover, termal
> drift, büyüyen asimetri) on-air etkiden **önce** öngörülür. *Ani* olaylar (GM
> çökmesi, fiber kesilmesi, switch reset) öngörülemez — orada değer **hızlı tespit
> + saniyeler içinde lokalizasyon** ve 2022-7'nin zaten koruduğu yerde "hangi bacak,
> neden" cevabıdır.

"Gizli hayalet" senaryoları:
- Grandmaster GNSS'i kaybeder, holdover'a girer — `offsetFromMaster` hâlâ 150 ns
  görünürken osilatör birkaç saniye/dakika içinde drift edecektir.
- Bir switch'in boundary clock'u sıcaklık/yük ile kayar.
- Bir optik/kablo asimetrik gecikme üretir (TX yolu ≠ RX yolu) → offset sistematik hata.
- IP fabric'te ECMP yeniden-hash → yol gecikmesi değişir, asimetri gibi görünür.
- Sahte/yanlış yapılandırılmış bir master BMCA'ya girer.

### 0.2 Kapsam
- Her ST 2110 uç noktasında (sunucu) çalışan **pasif, out-of-band** bir node ajanı.
- Node'lardan telemetri toplayan **merkezi korelasyon / arıza lokalizasyon motoru**.
- Alarm + NOC entegrasyonu + (opsiyonel, politika-kapılı) **remediation danışmanı**.

### 0.3 Kapsam-dışı (non-goals) — bilinçli olarak yapmıyoruz
| Yapmaz | Neden |
|--------|-------|
| Grandmaster / PTP master olmak | Ayrı, sertifikalı GM kümesinin işi |
| `ptp4l` / `phc2sys` yerine geçmek | Onları **tüketir**; PTP servo'yu GhostClock çalıştırmaz |
| PTP saatini adımlamak (step), `priority1` set etmek, BMCA'yı zorlamak | GM failover GM kümesinin işi; GhostClock **doğrular ve alarm verir**, müdahale etmez |
| Medya işleme / transcode / merge | 2022-7 merger zaten alıcıda; GhostClock **açıklar ve lokalize eder** |
| Ağ-tarafı otoritatif PTP ölçüm cihazının (T&M probu / RP 2059-15 cihazı) yerine geçmek | O referanstır; GhostClock **uç-nokta kapsamı + çoklu-node korelasyonu** ekler (§18) |
| Varsayılan olarak otomatik "switchover" | 2022-7 tek-bacak arızasını zaten gizler; varsayılan = gözlem + alarm (§9) |

### 0.4 Emniyet ilkesi
Node ajanı ağ açısından **salt-okunurdur**. Ajan çökerse yayın yolunda hiçbir şey
etkilenmez (out-of-band gözlem). Yalnız L3 remediation üretim ağına dokunur ve o da
politika + güven eşiği + blast-radius sınırı + otomatik rollback + hard kill-switch
arkasındadır (§11).

### 0.5 Referans yapılandırma — taban kararlar

Aşağıdaki 5 karar bu dokümanı **kendi kendine yeter** kılmak için verilmiştir
(2026 ana-akım ST 2110 tesisi varsayımı). Site keşfi geldiğinde "revize tetikleyicisi"
sütunundaki koşullar oluşursa güncellenir; §17 risk kaydı bunları izler.

| Konu | Taban karar | Gerekçe | Revize tetikleyicisi |
|------|-------------|---------|----------------------|
| **NIC** | **ConnectX-6 Dx / ConnectX-7 (`mlx5`)**, in-kernel sürücü; doğrulanmış alternatif **Intel E810 (`ice`)**. Medya düzlemi DPDK/tam-bypass kullanıyorsa GhostClock üretim data NIC'ine değil ayrı **mirror/monitoring portuna** bağlanır | `mlx5` broadcast 2110'da baskın (NVIDIA Rivermax); XDP-metadata RX timestamp + iyi PHC + PPS. Her iki NIC de kfunc destekli → **userspace-only zorunlu değil** | Farklı NIC ailesi; DPDK tam bypass; SmartNIC/DPU |
| **Switch + remediation** | Birincil arayüz **gNMI/gNOI + OpenConfig**; per-vendor adaptör (Arista eAPI / Cisco NX-API / Juniper NETCONF). **SNMP yalnız okuma.** Tesiste **broadcast controller / SDN orkestratör** (Nevion VideoIPath, Arista CloudVision + BC, Lawo, Riedel…) varsa L3 onun **northbound API'sine danışman** olarak bağlanır — switch'e doğrudan yazmaz | Tier-1 spine/leaf'lerin hepsi gNMI+OC destekler; broadcast'te flow routing'i zaten controller sahiplenir; doğrudan switch yazımı riskli | Controller yok **ve** vendor gNMI-write kısıtlı → Faz 5 PoC ile netleşir |
| **PTP topolojisi** | **Her switch'te Boundary Clock**, **tek domain (127)**, **çift yedek GM** (BMCA failover), PTP hem Red hem Blue fabric'te, multicast 224.0.1.129, **E2E request-response**, **one-step ve two-step** destekli. Unicast PTP medya düzleminde yok varsayılır. Çok-domain: N yapılandırılabilir, varsayılan 1 | JT-NM TR-1001 / ST 2059-2 ana-akım tasarım. Hibrit/TC segmentler §5.4 topoloji modeliyle zaten ele alınıyor | Site TC-only, çok-domain, veya ağ-başına ayrı domain |
| **Kernel** | Taban **≥ 6.1 LTS** (Debian 12, Ubuntu 24.04 / 22.04-HWE), hedef 6.6–6.8. **RHEL 9 (5.14-el9) mağazaları:** yalnız userspace `SO_TIMESTAMPING` yolu (XDP-metadata yok) | "**TC clsact + userspace `SO_TIMESTAMPING` varsayılan**" kararı (§2.3) bu soruyu bloklamaktan çıkarır; XDP-metadata (6.3+) sadece opsiyonel optimizasyon | Filo geneli <6.1 veya RHEL-ağırlıklı |
| **Yanlış-pozitif politikası** | **Advisory kapısı:** shadow 2–4 haftada fabric başına **≤1 hatalı DEGRADED/hafta** **ve** ops-kayıtlı olaylarda **recall ≥ %90**. **Otomasyon kapısı** (remediation-tipi başına): advisory'den sonra **+4–8 hafta**, **≤1 hatalı CRITICAL/çeyrek**, dry-run'da **sıfır** hatalı oto-aksiyon, **+ ops imzası** | Broadcast ops sahte **oto-aksiyonu** neredeyse hiç tolere etmez; sahte **alarm** ~1/hafta kabul edilebilir → CRITICAL/otomasyon kapısı çok daha sıkı | Ops farklı SLO dayatır |

---

## 1. v1 → v2 kritik düzeltmeler

| # | v1 iddiası | Neden yanlış | v2 düzeltmesi |
|---|-----------|--------------|---------------|
| 1 | `bpf_ktime_get_ns()` ile ns PTP faz farkı ölçülür | Software timestamp — paketin kernel'e ulaştığı an. IRQ coalescing (rx-usecs), NAPI, CPU yükü µs oynaklık katar; tel-varış anı değil | Zaman referansı **NIC PHC + `SO_TIMESTAMPING` (RX hardware)** ± monitor-only `ptp4l`; eBPF timing referansı değil, sadece paket patolojisi (§2, §3) |
| 2 | eBPF programı PTP offset'i doğrudan hesaplar | eBPF yalnız Sync RX bacağını görür; Delay_Req/Resp çiftini, servo state'i, asimetriyi bilemez | Offset/path-delay userspace'te: `pmc` yönetim verisi + kendi HW t2 + (ops.) monitor-only ptp4l füzyonu (§5.2–5.3) |
| 3 | Jitter > 1 µs → anında switchover | Tek transient hattı değiştirir; yanlış-pozitif felaket | State machine (NORMAL→SUSPECT→DEGRADED→CRITICAL), histerezis, çoklu-metrik AND, korelasyon (§8) |
| 4 | ST 2022-7 = "yedek hatta geç" | 2022-7 **seamless protection switching**'tir: A/B bacak sürekli aktif, alıcı merger paket bazında sağlamı seçer; "geçiş anı" yoktur | Değerli aksiyon: **hangi bacak bozuk**, merge penceresi (skew) risk altında mı, network controller'a degraded-path bildir (§9) |
| 5 | Sadece packet jitter izlenir | Asıl tehlike **GM holdover / clockClass degrade** — offset normalken risk yüksek | GM izleme: `clockClass`, `clockAccuracy`, `offsetScaledLogVariance`, `priority1/2`, `stepsRemoved`, `timeTraceable`, GM identity değişimi (§5.1, §6.3) |
| 6 | NIC olarak i40e (X710/XL710) önerilir | i40e sürücüsü `bpf_xdp_metadata_rx_timestamp()` **desteklemez** | E810 (`ice`) veya ConnectX-5/6/7 (`mlx5`); veya userspace `SO_TIMESTAMPING` yolu (§13) |

---

## 2. Ölçüm doğruluğu gerçeği

### 2.1 Zaman damgası katmanları

```
paket telde  →  NIC PHY/MAC  →  NIC RX kuyruğu / DMA  →  IRQ+NAPI  →  XDP  →  skb  →  soket
    │              │                    │                   │          │       │       │
    │       HW timestamp (PHC, ~ns)     └────────── buradan sonrası yazılım, µs oynaklık ─────┘
    │       ← istediğimiz referans
```

- **`bpf_ktime_get_ns()` / `__sk_buff->tstamp`** → paket patolojisi için yeterli
  (sıralama, kabaca varış), **zaman referansı için değil**.
- **NIC HW RX timestamp** (PHC saatinden) → zaman referansımız.

### 2.2 Linux'ta HW zaman damgası — mekanizmalar

| Katman | Mekanizma | Not |
|--------|-----------|-----|
| NIC yeteneği | `ethtool -T eth0` → desteklenen TX/RX HW modları, filtreler, PHC index | Filtre desteği NIC'e göre değişir; NIC isteği "yükseltebilir" (`PTP_V2_L4_EVENT`→`PTP_V2_EVENT`) |
| NIC'te HW TS aç | `SIOCSHWTSTAMP` ioctl; `rx_filter = HWTSTAMP_FILTER_ALL` | **Cihaz-global**, per-socket değil |
| `ptp4l` ile çakışma | `ptp4l` de `SIOCSHWTSTAMP` çağırır (tipik `PTP_V2_EVENT`) | Çözüm: `ptp4l.conf` → `hwts_filter full` → `FILTER_ALL`; böylece RTP paketleri de damgalanır, tek yazan olur |
| Sokette TS iste | `setsockopt(SO_TIMESTAMPING, RX_HARDWARE \| RAW_HARDWARE \| SOFTWARE \| OPT_TSONLY)` | TS'ler `recvmsg()` + `SCM_TIMESTAMPING` cmsg'de; `ts[2]` = ham HW |
| PHC ↔ sistem saati | `/dev/ptpN` + `PTP_SYS_OFFSET_PRECISE` ioctl (PCIe PTM / cross-timestamp); yoksa `PTP_SYS_OFFSET_EXTENDED` | `phc2sys` bunu sürekli yapar |
| PHC ↔ GNSS | `ts2phc` (PPS → PHC), sadece yerel GPS varsa | Tier 3 referans (§3) |

### 2.3 eBPF tarafında HW timestamp: XDP vs TC

| Yol | HW timestamp erişimi | Maliyet / risk |
|-----|----------------------|----------------|
| **XDP** + `bpf_xdp_metadata_rx_timestamp()` (kfunc, kernel ≥6.3) | Doğrudan XDP'de, **sürücü destekliyorsa**: `ice`, `mlx5`, `igc`, `stmmac`, `veth`. **`i40e` yok** | XDP attach bazı sürücülerde link'i kısa süre düşürebilir; `DRV_MODE`→`SKB_MODE` fallback; bakım penceresinde attach |
| **TC / clsact ingress** BPF | **Erişemez** — `skb->hwtstamps` için stabil BPF helper yok | NIC reset yok; en güvenli varsayılan |
| **Userspace `SO_TIMESTAMPING`** (UDP/`AF_PACKET`) | Her HW-TS NIC'te çalışır, sürücü XDP-metadata desteğinden bağımsız | Kopya maliyeti; yüksek-hızlı RTP için (seq,SSRC) ile eBPF sayaçlarına eşlenir |

**Karar:** Varsayılan = **TC clsact (paket patolojisi) + userspace `SO_TIMESTAMPING` (HW timestamp)**.
XDP + metadata kfunc, desteklenen sürücülerde (`ice`/`mlx5`) yüksek-hızlı RTP'yi de
kopyasız damgalamak için **opt-in optimizasyon**.

### 2.4 "ns damgası" ≠ "ns doğruluk" — hata bütçesi ayrı karakterize edilir
- NIC timestamp granülaritesi ve osilatör stabilitesi (sıcaklık, Allan sapması)
- Switch **boundary/transparent clock** doğruluğu (`correctionField` residency hatası)
- Kablo/optik **asimetri** (TX ≠ RX yol gecikmesi → `(d_ms − d_sm)/2` offset hatası)
- PTP mesaj hızı (ST 2059-2: Sync ~8/s) → örnekleme üst sınırı
- Ürün her offset'i **güven aralığıyla** raporlar (`offset = X ± e ns`), tek sayı basmaz.

---

## 3. Bağımsız ölçüm — 4 katmanlı güven modeli

Tek bir kaynağa (özellikle üretim `ptp4l` servosuna) güvenmek yanlıştır: servo
yanlış yapılandırılmış, aşırı filtreliyor, yanlış portta veya bug'lı olabilir.
GhostClock ölçümü kademeli olarak bağımsızlaştırır:

| Tier | Ne | Neyi yakalar | Neyi yakalamaz | Maliyet |
|------|----|--------------| ---------------|---------|
| **0** | Üretim `ptp4l`'ın `pmc` / UDS-RO telemetrisi | Servo state, GM datasetleri, mesaj timeout sayaçları | Servo'nun kendi yalanı | Yok |
| **1** | **Kendi HW RX t2'miz** + eBPF'in Sync/Follow_Up parse'ı + ödünç `meanPathDelay` ile `offset = (t2 − t1) − mpd` yeniden hesap (`t1 = preciseOriginTimestamp + ΣcorrectionField`) | Servo aşırı filtre / stale t1 / yanlış port; ptp4l ↔ bağımsız ölçüm sapması | Asimetri hatası (mpd varsayımını paylaşır) | Düşük (socket + parse) |
| **2** | **Monitor-only `ptp4l`** instance: `clientOnly 1`, `free_running 1`, ayrı `uds_address`, `hwts_filter full` — PHC'yi disipline **etmez**, sadece ölçer; `TIME_STATUS_NP.master_offset` ikinci bağımsız görüş | Asimetri drift, servo filtreleme, konfig hatası | Sistematik path asimetrisi (Delay mekanizması aynı) | Küçük ekstra Delay_Req trafiği; domain'de ikinci (BMCA-dışı) saat — **opsiyonel/kapatılabilir** |
| **3** | Yerel **GNSS + `ts2phc`**: GPS-disipline PHC'ye karşı PTP-türevi offset | Her şey (asimetri dahil) | — | Donanım (GPS anteni + PPS) |

MVP: Tier 0 + Tier 1. Prodüksiyon: Tier 2 varsayılan açık. Kritik odalar: Tier 3.

---

## 4. Sistem mimarisi ve dağıtım modeli

```
                  ┌───────────────────────────────┐
                  │       GRANDMASTER (GM)        │  SMPTE ST 2059-2 profili
                  │   GNSS + holdover osilatörü   │  (domain 127 vars.)
                  └───────────────┬───────────────┘
                    Announce / Sync / Follow_Up / Delay_Resp
                    ┌─────────────┴─────────────┐
                 AĞ A                        AĞ B          (SMPTE ST 2022-7 ikiz fabric)
            (BC'li switch'ler)          (BC'li switch'ler)
                    │                           │
               NIC-A + PHC-A                NIC-B + PHC-B
                    │                           │
          ┌─────────▼───────────────────────────▼─────────┐
          │        GHOSTCLOCK NODE AJANI (pasif, OOB)     │
          │                                               │
          │  L0 kaynaklar                                 │
          │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌───┐ │
          │  │ eBPF/TC  │ │ SO_TIME- │ │ ptp4l    │ │mon│ │
          │  │ paket    │ │ STAMPING │ │ UDS-RO / │ │-ly│ │
          │  │ patoloji │ │ HW t2    │ │ pmc      │ │ptp│ │
          │  └────┬─────┘ └────┬─────┘ └────┬─────┘ └─┬─┘ │
          │       └────────────┴───────┬────┴─────────┘   │
          │                            ▼                  │
          │  L1  TIME HEALTH ENGINE (füzyon + baseline)   │
          │  offset±e · PDV/jitter · path-delay · asimetri│
          │  GM stabilite · servo · RTP sağlık · anomaly  │
          │        → sağlık skoru 0–100 + durum + güven   │
          └────────────────────────┬─────────────────────┘
                    mTLS · OTLP/gRPC (PHC/TAI + UTC + MONOTONIC damgalı)
                                   ▼
          ┌───────────────────────────────────────────────┐
          │  L2  MERKEZİ KORELASYON / FAULT LOCALIZATION   │
          │  topoloji grafiği · çoklu-node korelasyon      │
          │  fabric telemetri feed (gNMI: iface/route/PIM) │
          │  → "hangi switch / GM / host / bacak" + kanıt  │
          └───────────────────────┬───────────────────────┘
                    ┌─────────────┴─────────────┐
                 HEALTHY                   DEGRADED / CRITICAL
                    │                          │
                 gözlem        ┌───────────────┼────────────────┐
                            alarm/NOC    2022-7 merge      L3 REMEDIATION
                            (kanıtlı)    sağlık doğrula    DANIŞMANI (ayrı
                                                          servis, politika-kapılı,
                                                          kill-switch'li)
```

### 4.1 Katmanlar
| Katman | Sorumluluk | Teknoloji | Ağa yazma? |
|--------|-----------|-----------|-----------|
| **L0** | Ham gözlem | C + libbpf/CO-RE; linuxptp | Hayır |
| **L1** | Füzyon, skor, baseline, durum makinesi | Rust daemon | Hayır |
| **L2** | Topoloji, korelasyon, lokalizasyon | Rust/Go servis + zaman serisi DB | Hayır (sadece fabric'ten **okur**) |
| **L3** | Remediation danışmanı | Ayrı Go servisi, kendi dar-kapsamlı kimlik bilgisiyle | Evet — politika-kapılı (§11) |

### 4.2 Paketleme ve privilege
- Dağıtım: Kubernetes **DaemonSet** veya `systemd` servisi. `hostNetwork`, NIC'e NUMA-yerel housekeeping çekirdeğine pin (`isolcpus` dışı).
- Yetkiler (kernel ≥5.8): `CAP_BPF` + `CAP_NET_ADMIN` (TC/XDP attach, `SIOCSHWTSTAMP`) + `CAP_PERFMON` (ringbuf/perf). `/dev/ptpN` ve `ptp4lro` soketi dosya/soket izinleriyle.
- `systemd`: `AmbientCapabilities=` yalnız bunlar, `CapabilityBoundingSet=` daralt, `RestrictAddressFamilies=AF_NETLINK AF_PACKET AF_INET AF_UNIX`, `SystemCallFilter=@system-service`, ayrı unprivileged kullanıcı.
- Ajan **root gerektirmez**; L3 ajan ile aynı host'ta çalışmaz.

---

## 5. Node ajanı bileşenleri

### 5.1 eBPF / TC paket probu — ne yapar, ne yapmaz

**Yapar** (clsact ingress; minimum iş: parse → per-CPU özet → ring buffer):

PTP ortak başlık (34 bayt) — byte offsetleri (doğrula: IEEE 1588-2019 §13.3):

| Alan | Offset | Kullanım |
|------|--------|----------|
| `messageType` | `data[0] & 0x0F` | Sync 0x0 / Delay_Req 0x1 / Follow_Up 0x8 / Delay_Resp 0x9 / Announce 0xB / Signaling 0xC / Management 0xD |
| `versionPTP` / `minorVersionPTP` | `data[1]` | 1588-2008 (v2) vs 2019 (v2.1) ayrımı |
| `domainNumber` | `data[4]` | Yapılandırılan PTP domain('ler)ini filtrele |
| `flagField` | `data[6..7]` | `twoStepFlag`, `unicastFlag`, `leap59/61`, `currentUtcOffsetValid`, `ptpTimescale`, `timeTraceable`, `frequencyTraceable` |
| `correctionField` | `data[8..15]` | 64-bit, ns × 2¹⁶; TC residency + asimetri düzeltmesi birikimi |
| `sourcePortIdentity` | `data[20..29]` | clockIdentity(8) + portNumber(2) — hangi saatten |
| `sequenceId` | `data[30..31]` | Kayıp / tekrar / sıra bozukluğu; Sync↔Follow_Up eşleştirme |
| `logMessageInterval` | `data[33]` | Beklenen mesaj hızı |

Mesaj gövdesi (offset 34'ten; doğrula: IEEE 1588-2019 §13.5 Announce, §13.6–13.8 Sync/Follow_Up/Delay_Resp — 1588-2008 ile bu alanlarda aynı):

| Mesaj | Alan | ~Offset | Not |
|-------|------|---------|-----|
| Sync/Follow_Up/Delay_Resp | `(precise)originTimestamp` | `data[34..43]` (6 s + 4 ns) | **one-step:** Sync taşır. **two-step:** Follow_Up taşır → Sync ile `(sequenceId, sourcePortIdentity)` üzerinden eşleştir |
| Announce | `grandmasterPriority1` | `data[47]` | GM seçim önceliği değişimi = failover sinyali |
| Announce | `grandmasterClockQuality.clockClass` | `data[48]` | **6→7→52/187** holdover merdiveni (248 = default/free-run) |
| Announce | `clockAccuracy` | `data[49]` | GM doğruluk sınıfı |
| Announce | `offsetScaledLogVariance` | `data[50..51]` | GM osilatör kalitesi — artış = degrade |
| Announce | `grandmasterPriority2` | `data[52]` | — |
| Announce | `grandmasterIdentity` | `data[53..60]` | Kimlik değişimi = GM failover **oldu** |
| Announce | `stepsRemoved` | `data[61..62]` | Topoloji derinliği; ani artış = yol değişimi |
| Announce | `timeSource` | `data[63]` | GNSS / atomic / internal osc / PTP |

> **Önemli:** Announce parse'ı sayesinde **GM holdover başlangıcı, variance
> degrade'i, GM failover'ı ve traceability kaybı `pmc`/`ptp4l` olmadan pasif
> görülür.** Bu, ürünün en ucuz ve en güçlü öngörücü sinyalidir.

RTP / ST 2110 (RTP başlığı: `seq` `data[2..3]`, `timestamp` `data[4..7]`, `SSRC` `data[8..11]`):

| Metrik | Anlamı |
|--------|--------|
| `seq` boşluğu / atlaması | Paket kaybı (per-SSRC last-seq) |
| Paketler arası varış (IAT) histogramı → **PDV** | ST 2110-21 ağ uyum modeli sapması (Type N/W bekleneni: `T_frame / N_paket`) |
| Reorder / dup sayısı | ECMP / yol dengesizliği |
| Burst boyutu (Cinst) | Shaper/queue sorunu |
| A-bacağı ↔ B-bacağı skew | ST 2022-7 merge penceresi riski (ingress ifindex / dst mcast ile ayır) |
| RTP timestamp ↔ PHC farkı | Essence gerçekten PTP'ye kilitli mi |

Taşıma: ST 2059-2 pratiğinde PTP = UDP/IPv4 multicast (224.0.1.129, port 319/320).
L2 PTP (ethertype `0x88F7`) varsa o da parse edilir (aynı başlık, IP/UDP katmanı yok).
Unicast/Signaling: `unicastFlag` set + dst multicast değil ise unicast PTP; Signaling
(0xC) `REQUEST_UNICAST_TRANSMISSION` TLV'lerini say (unicast negotiation sağlığı).

**Yapmaz:** her paketi userspace'e kopyalamaz · PTP offset/meanPathDelay hesaplamaz ·
zaman referansı üretmez · BMCA yorumlamaz (o L1'de).

Map'ler: `PERCPU_HASH` per-SSRC ve per-source-clock state; `RINGBUF` olaylar;
`ARRAY` config (domain'ler, portlar, leg eşlemesi). Histogramlar per-CPU, 1 Hz flush.

### 5.2 PHC / linuxptp gözlemcisi (Tier 0)

`ptp4l` salt-okunur UDS (`uds_ro_address` / `ptp4lro`, linuxptp ≥3.1) veya `pmc -u -b 0`
ile 1 Hz:

| Dataset | Kritik alanlar |
|---------|----------------|
| `TIME_STATUS_NP` | `master_offset`, `ingress_time`, `cumulativeScaledRateOffset`, `gmPresent`, `gmIdentity` |
| `CURRENT_DATA_SET` | `stepsRemoved`, `offsetFromMaster`, `meanPathDelay` |
| `PARENT_DATA_SET` | `grandmasterIdentity`, `grandmasterClockClass`, `grandmasterClockAccuracy`, `grandmasterOffsetScaledLogVariance`, `grandmasterPriority1/2` |
| `PORT_DATA_SET` | port state (SLAVE/MASTER/UNCALIBRATED/FAULTY), `logSyncInterval` |
| `PORT_STATS_NP` | Sync/Announce/Delay_Resp RX/TX sayaçları |
| `PORT_SERVICE_STATS_NP` | `announce_timeout`, `sync_timeout`, `delay_timeout` sayaçları |

Ayrıca: servo state (`s0` unlocked / `s1` calibrating / `s2` locked), frekans
düzeltmesi (ppb) trendi, PHC↔CLOCK_REALTIME offset (`phc2sys` / `PTP_SYS_OFFSET_PRECISE`).

### 5.3 Monitor-only `ptp4l` (Tier 2, opsiyonel)

Ayrı instance: `clientOnly 1` (linuxptp <4.0'da `slaveOnly 1`), `free_running 1`
(PHC'yi **disipline etmez**), `hwts_filter full`, ayrı `uds_address`, düşük
`priority1/2` + `serverOnly 0` ile BMCA'yı **kazanmaz**. `TIME_STATUS_NP.master_offset`
= üretim servosundan bağımsız ikinci offset ölçümü. İki ölçüm ayrışırsa → "ölçüm
güvenilmez" bayrağı, karar verme.

### 5.4 Asimetri + topoloji farkındalığı

Klasik hesap: `meanPathDelay = [(t2−t1)+(t4−t3)]/2`, `offset = (t2−t1) − mpd`.
Asimetri (`d_ms ≠ d_sm`) → hata ≈ `(d_ms − d_sm)/2`, formül sessizce sapar.

**Segment başına saat topolojisi modellenmeli** (yoksa `correctionField`/offset
mantığı yanlış tetikler):

| Ağ tipi | `correctionField` davranışı | İzlenecek sinyal |
|---------|-----------------------------|------------------|
| **Boundary Clock** (ST 2059-2 önerisi) | Her BC Sync'i yeniden üretir → CF ~0 kalır | Per-hop `offsetFromMaster` (BC'lerden `pmc` ile), `stepsRemoved` |
| **Transparent Clock** | CF yol boyunca birikir (residency + P2P link delay) | CF büyüme hızı, CF varyansı |
| **Hibrit** | Segment bazlı karışık | Her segment ayrı sınıflandırılır |

Ayrıca: `meanPathDelay` ani sıçraması (18.1 µs → 31 µs) = asimetri/rerouting;
`correctionField` varyans artışı = TC yükü/sorunu; E2E vs P2P mekanizma tutarlılığı.

### 5.5 RTP / ST 2110 essence monitörü

- ST 2110-20 (video) / -30 (ses, AES67) / -40 (ANC) akışları **ortak PTP'ye** kilitli mi.
- ST 2110-21: sender zamanlama modeli — ağ uyum modeli (`Cmax` leaky-bucket),
  sanal alıcı buffer (VRX), Type N/NL/W. Ölçülen: IAT dağılımı vs ideal, `Cinst` vs `Cmax`,
  alıcı buffer headroom.
- **Essence-sınıfı bazlı eşikler:** AES67 sesi videodan **çok daha dar** toleranslıdır
  (paket süresi 1 ms / 125 µs; link offset bütçesi küçük). PTP bozulunca **ses önce ve
  en sert** etkilenir (klik/pop → mute). Eşikler per-essence-class tanımlanır.
- ST 2022-7: A/B paket eşleşmesi, skew, merger de-jitter buffer doluluğu; alarm
  eşiği = `skew > (buffer_derinliği − guard)` (buffer derinliği operatör config'i).
- RP 2129 sinyalleri: RTP kaybı, IAT/jitter, paket hızı sapması.

---

## 6. Time Health Engine

### 6.1 Sağlık skoru (0–100, node/iface/leg başına)

Ağırlıklar **tasarım başlangıcı**dır; §7 metodolojisiyle sahada kalibre edilir.

```
Health =
    0.25 × offset_score        (|offset| güven aralığıyla; spec-floor + baseline p99.9)
  + 0.15 × pdv_jitter_score    (RTP IAT dağılımı + Sync PDV; essence-sınıfı ağırlıklı)
  + 0.12 × path_delay_score    (meanPathDelay kararlılığı; sıçrama yok)
  + 0.10 × asymmetry_score     (correctionField + d_ms/d_sm tutarlılığı; topoloji-farkında)
  + 0.15 × gm_stability_score  (clockClass, offsetScaledLogVariance, GM identity sabit)
  + 0.10 × servo_score         (locked mı; frekans düzeltme trendi; monitor-only ile ayrışma)
  + 0.08 × rtp_health_score    (kayıp, reorder, marker/timing)
  + 0.05 × message_health_score (Announce/Sync/Delay timeout sayaçları)
```

```
100 ─┬─ HEALTHY   → gözlem
 85 ─┤
 70 ─┼─ WARNING   → NOC bilgi, trend takibi
 55 ─┤
 40 ─┼─ DEGRADED  → alarm + fault localization + 2022-7 merge sağlık kontrolü
 25 ─┤
  0 ─┴─ CRITICAL  → eyleme dönüştürülebilir uyarı (+ politika-kapılı otomasyon)
```

Her skor bir **güven** değeri de taşır (ölçüm kaynak sayısı, kaynakların uyumu,
örnek yoğunluğu). Düşük güven → otomasyon devre dışı.

### 6.2 Fingerprint / anomali skoru
Cihaz-çifti başına baseline öğrenilir (§7). Kısa-pencere dağılımının baseline'a
göre robust sapması (MAD z-skoru) `anomaly_score` üretir; PTP kopmadan DEGRADED
tetikleyebilir. **Her alarm açıklanabilir**: "offset 650 ns; baseline p99.99 = 130 ns;
MAD z = 11; trend +40 ns/dk, 6 dk".

### 6.3 Öngörücü sinyaller
| Sinyal | Yorum |
|--------|-------|
| `clockClass` 6→7→52/187 | GM holdover'a giriyor / spec dışına çıkıyor |
| `offsetScaledLogVariance` ↑ | GM osilatör kalitesi düşüyor |
| Frekans düzeltmesinde monoton drift (CUSUM) | Yerel osilatör kayıyor, offset henüz küçük |
| `meanPathDelay` trend kayması | Yol asimetrisi büyüyor |
| `timeTraceable` bit'i düştü | GNSS izi kayboldu — offset normalken risk **yüksek** |
| Monitor-only ptp4l ↔ üretim servo ayrışması | Servo filtreleme/konfig sorunu |

---

## 7. Kalibrasyon metodolojisi

### 7.1 Baseline toplama
- **En az 72 saat, tercihen 1–2 hafta.** Daypart'ları kapsamalı (canlı haber
  blokları, playout, ingest burst'leri — tesis medya yükü saate göre değişir).
- Kayıt: `(GM, port, leg)` başına `offsetFromMaster`, `meanPathDelay`, Sync PDV,
  `correctionField`, essence-sınıfı başına RTP IAT, mesaj-timeout sayaçları.

### 7.2 Eşik türetme
- **Per-link, yüzdelik tabanlı.** Örn. DEGRADED offset eşiği =
  `max(spec_floor, p99.9(baseline) × k)`.
- **`spec_floor`** = ST 2059-2 / tesis SLA'sından statik zemin (örn. tesis geneli
  ±1 µs faz; ses için daha sıkı). Statik zemin, "yavaş gerçek bozulmanın normal
  öğrenilmesini" engeller.
- **Dinamik tavan** = öğrenilmiş davranıştan.

### 7.3 Anomali tespiti — basit ve açıklanabilir başla
| Detektör | Amaç |
|----------|------|
| Robust z-skoru / MAD | Ani sapma (spike) |
| EWMA | Kısa-orta vadeli trend |
| CUSUM | Yavaş drift (holdover başlangıcı) — rolling baseline'ı **yok sayar** |
| Mevsimsellik / bakım penceresi bastırma | Bilinen planlı olaylar (uydu pencereleri, bakım) |

ML'e (isolation forest / seasonal-hybrid ESD) **yalnız** basit detektörler
shadow-mode'da gerçek olayları kaçırırsa geçilir. Her alarm açıklanabilir kalır.

### 7.4 Shadow-mode kabul kriteri
- 2–4 hafta: alarm üret, **aksiyon üretme**.
- Ölç: **precision** (hatalı DEGRADED / hafta) ve **recall** (ops'un kaydettiği
  olayları yakaladı mı?).
- "Advisory" moda terfi: precision ≥ hedef.
- "Automation" moda terfi: ek advisory-mode doğruluk periyodu + ops imzası.

### 7.5 Sürekli rekalibrasyon
- Rolling baseline (örn. 30 gün) + statik `spec_floor` zemini + uzun-vadeli CUSUM
  (baseline'dan bağımsız) → yavaş gerçek degrade "normal" olarak öğrenilmez.

---

## 8. Durum makinesi ve karar mantığı

```
        ┌───────────┐
        │  HEALTHY  │
        └─────┬─────┘
              │ anomaly_score > 0.7  VEYA  |offset| > 500 ns (5 ardışık örnek)
              ▼
        ┌───────────┐
        │  SUSPECT  │  iç durum; alarm yok; örnekleme hızlanır; kanıt toplanır
        └─────┬─────┘
              │ koşul ≥100 ms sürekli  VEYA  PDV trend↑  VEYA  servo→holdover
              ▼
        ┌───────────┐
        │ DEGRADED  │  → alarm + fault localization + 2022-7 merge sağlık kontrolü
        └─────┬─────┘
              │ |offset| > 2 µs sürekli  VE  ( servo unlocked
              │                              VEYA path_delay anomali
              │                              VEYA GM identity/priority değişti
              │                              VEYA RTP path degraded )
              │                          VE  güven ≥ eşik
              ▼
        ┌───────────┐
        │ CRITICAL  │  → eyleme dönüştürülebilir uyarı
        └─────┬─────┘   (+ politika + korelasyon onayı ile otomatik remediation)
              ▼
   2022-7 merge sağlık doğrula ─┬─ SDN/routing remediation (politika-kapılı)
                                └─ operatöre lokalize arıza raporu
```

**Kurallar**
- Verilen eşikler **tasarım örneği**; sahada kalibre (§7); RP 2059-15 birleşik
  izleme yaklaşımıyla uyumlu.
- **Tek metrik asla otomasyon tetiklemez** — CRITICAL çoklu-metrik AND + güven eşiği.
- Flapping koruması: histerezis, `min_hold_time`, failback gecikmesi ≥30 s, ardışık-örnek sayacı.
- Her geçiş **kanıtla** loglanır (metrik, eşik, süre, kaynak uyumu).

---

## 9. Aksiyon katmanı — SMPTE ST 2022-7 doğru çerçeve

### 9.1 2022-7 nasıl çalışır
```
Kaynak ──┬── Ağ A ──┐
         │           ├─► Alıcı MERGER → paket bazında sağlam kopyayı seç
         └── Ağ B ──┘
seq 1001: A✔ B✔ → kullan   seq 1002: A✗ B✔ → B   seq 1003: A✔ B✔ → devam
```
İki bacak **zaten sürekli aktif**. "Geçiş anı" yoktur — bu **seamless protection
switching / packet redundancy**'dir. Tek-bacak arızasında yayın zaten korunur.

### 9.2 GhostClock'un gerçek aksiyonu
```
zamanlama anomalisi
  ↓ hangi bacak? (A/B per-node ayrı ölçülür)
  ↓ merge penceresi risk altında mı? (skew > buffer − guard)
  ↓ ECMP/rerouting mi? (fabric telemetri: iface flap, PIM/IGMP, route değişimi ile korele et)
  ↓ network controller'a "degraded path" bildir (gNMI/NETCONF)
  ↓ remediation: multicast (PIM/IGMP) yeniden yönlendirme | QoS/queue düzeltme | ECMP hash
  ↓ GM problemiyse: BMCA'nın yedek GM'e geçişini DOĞRULA (zorlama değil)
```
- Varsayılan: **gözlem + alarm + öneri.** Otomasyon opt-in, remediation-tipi ve
  kapsam bazında.
- 2022-7 tek-bacak arızasını gizlediği için çoğu durumda doğru aksiyon **sadece
  alarm + lokalize**. Otomatik remediation yalnız "**her iki bacak risk altında**"
  veya "PDV tesis-geneli alıcı buffer'ını aşmak üzere" durumları için.
- **Tercih edilen L3 yolu (bkz §0.5):** tesiste broadcast controller / SDN
  orkestratör varsa GhostClock onun northbound API'sine **danışman** olur
  ("leg A / path X degraded") — flow routing'i zaten o sahiplenir. Doğrudan
  gNMI/NETCONF switch yazımı yalnız controller olmayan tesislerde, Faz 5 PoC'undan
  sonra.

---

## 10. Merkezi korelasyon / Fault Localization

### 10.1 Korelasyon kuralları
Topoloji grafiği: GM → spine → leaf → host, A/B bacak ayrı.

| Gözlem | Olası kök neden |
|--------|-----------------|
| Bir leaf altındaki tüm RX bozuk, diğerleri temiz | O leaf veya upstream'i |
| Tek RX bozuk | O host NIC / kablo / optik |
| Tüm tesis aynı anda | GM veya ortak upstream PTP path |
| Sadece A bacağı tüm node'larda bozuk | Ağ A omurgası |
| Asimetri sıçraması + fabric'te aynı anda route/iface değişimi | **Meşru** ECMP rehash — alarm bastır / düşük öncelik |

Çıktı: **olasılıklı arıza konumu + kanıt zinciri** (node listesi, metrikler, PHC/TAI
zaman damgaları). Tektronix ile port-port gezmeye karşı asıl üstünlük: MTTL
(lokalize etme süresi) saatlerden saniyelere.

**Olay tekilleştirme:** L2, aynı kök nedene bağlı node-seviyesi DEGRADED'leri **tek
incident**'e toplar (40 node alarmı değil, 1 olay + etkilenen node listesi). NOC tek
bildirim + kanıt alır.

### 10.2 Veri modeli (özet şema)

```
TelemetrySample {
  node_id, iface, leg (A|B), gm_identity, domain
  t_phc_tai, t_utc, t_monotonic            // üç damga; korelasyon PHC/TAI'de
  offset_ns, offset_conf_ns, mean_path_delay_ns
  sync_pdv_ns, correction_field_ns, steps_removed
  gm_clock_class, gm_accuracy, gm_variance, gm_priority1, gm_priority2
  flags { time_traceable, freq_traceable, leap }
  servo_state, freq_adj_ppb
  measurement_tier (0|1|2|3), source_agreement
}
RtpStreamSample {
  node_id, leg, stream_id, essence_class (video|audio|anc)
  lost, reordered, dup, iat_hist[], leg_skew_ns, rtp_vs_phc_ns
}
HealthEvent {
  node_id, iface, leg, ts_phc_tai
  state (HEALTHY..CRITICAL), health_score, confidence
  contributing { metric, value, threshold, baseline_p99_9, z }[]
  predicted_failure { type, eta_estimate }
}
TopologyNode { id, kind (gm|spine|leaf|host), clock_mode (bc|tc|oc), parent, leg }
LocalizationResult {
  incident_id, ts_range, suspected { location, kind, probability }[]
  evidence_nodes[], corroborating_fabric_events[]
}
```

- **Metrik kaynağı:** düşük-kardinalite health/PTP metrikleri → Prometheus;
  yüksek-kardinalite per-stream / per-Sync ham örnekler → kolonlu depo
  (ClickHouse / VictoriaMetrics / obje deposunda Parquet) fingerprint eğitimi ve
  adli tekrar-oynatma için (OTLP veya Kafka topic ile).
- **Saklama:** ops metrikleri 30–90 gün; ham örnekler 7–14 gün sıcak + soğuk arşiv.

---

## 11. Güvenlik ve emniyet

### 11.1 Privilege modeli
- L0/L1 ajan ağ açısından **salt-okunur**. Yetkiler yalnız `CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON`.
- L3 remediation **ayrı servis**, ayrı kimlik bilgisiyle, network controller'a
  **dar-kapsamlı** operasyonlar (multicast join ayarı, QoS, route **okuma**) —
  asla "switch'i yeniden yapılandır" değil.

### 11.2 Kontrol düzlemi
- Node → korelasyon: **mTLS**, per-node client sertifikası; node yalnız kendi
  telemetrisini yayımlar (cert SAN ile authz).
- Korelasyon → L3 → controller: remediation API kimlik bilgisi yalnız L3'te,
  belirli operasyonlara scoped.
- Her remediation: **imzalı karar kaydı** (node'lar, metrikler, eşikler, güven,
  zaman), **append-only audit log**, senkron NOC bildirimi.

### 11.3 Remediation emniyeti (keskin kenar)
| Kontrol | Kural |
|---------|-------|
| Varsayılan | **Observe-only.** Otomasyon opt-in, tip ve kapsam bazında |
| Güven kapısı | Sadece `confidence ≥ eşik` **VE** ≥2 bağımsız sinyal **VE** korelasyon motoru hemfikir **VE** change-freeze penceresinde değil |
| Blast radius | Bir oto-aksiyon en fazla N flow / bir leaf / bir bacak / T dakika; fazlası insan onayı |
| Dry-run | Amaçlanan aksiyon + öngörülen etki loglanır; politika geçerse uygulanır |
| Otomatik rollback | X saniyede sağlık düzelmezse geri al + eskalasyon |
| Kill-switch | Tek bayrak → tüm sistem observe-only, bir kontrol döngüsünde etkili; fiziksel runbook |
| PTPّ'ye dokunma | GM/BMCA/`priority1`/step asla değiştirilmez — sadece gözlem + doğrulama |

### 11.4 FMEA (arıza modları)
| Arıza | Etki | Azaltma |
|-------|------|---------|
| Ajan yanlış CRITICAL üretir | Gereksiz alarm / (oto ise) yanlış aksiyon | Observe-only başlangıç; güven eşiği; çoklu-sinyal; geri-alınabilirlik |
| Korelasyon motoru node'lardan koptu | Lokalizasyon yok | Node'lar lokal karar veremez (yalnız alarm); "advisory only" moda düş |
| Ajanın kendi PHC'si bozuk | Ölçüm yanlış | Tier 0/1/2 çapraz kontrol; üçü ayrışırsa "ölçüm güvenilmez", karar verme |
| İki node çelişir | Belirsizlik | Korelasyon: çoğunluk + topoloji önceliği; çelişkinin kendisi alarm |
| Remediation broadcast'i bozar | On-air etki | Dry-run + rate-limit + blast-radius + otomatik rollback + kill-switch |
| XDP attach NIC/sürücüde sorun | Link kesintisi | Varsayılan TC clsact (attach reset yok); XDP opt-in + sürücü allowlist + `SKB_MODE` fallback |
| `hwts_filter` çakışması (ajan ↔ ptp4l) | HW timestamp kaybı | Filo genelinde `hwts_filter full`; deploy öncesi `FILTER_ALL` kabul testi |
| Ajan kompromize | Sahte telemetri | Korelasyon node'ları birbirine + fabric telemetrisine çapraz-kontrol eder; tek node CRITICAL asla oto-aksiyon yapmaz; "node integrity" alarmı |
| phc2sys bozuk (bir node) | Node UTC drift → olaylar korelasyonda kayar | Kendisi tespit edilebilir semptom → node-health alarmı |

### 11.5 BPF tedarik zinciri
Program hash pinning, yalnız bilinen/imzalı obje yükleme, `bpftool prog show` audit,
vetted kaynaktan CO-RE, tekrarlanabilir build.

---

## 12. Gözlemlenebilirlik

### 12.1 Prometheus metrikleri (kaynak etiketiyle)
```
# PHC / linuxptp (Tier 0) + monitor-only (Tier 2)
ghostclock_offset_from_master_ns{node,iface,leg,tier}          -180
ghostclock_offset_confidence_ns{node,iface,leg}                45
ghostclock_mean_path_delay_ns{node,iface,leg}                  18120
ghostclock_servo_state{node,iface}                             2     # 0=unlock 1=calib 2=lock
ghostclock_freq_adjustment_ppb{node,iface}                     -12.4
ghostclock_tier_disagreement_ns{node,iface}                    30
# GM (Announce parse — Tier bağımsız)
ghostclock_gm_clock_class{node,gm_identity}                    6
ghostclock_gm_offset_scaled_log_variance{node,gm_identity}     20061
ghostclock_gm_identity_changes_total{node}                     0
ghostclock_gm_time_traceable{node,gm_identity}                 1
# eBPF paket patolojisi
ghostclock_ptp_sync_pdv_ns{node,iface,leg}                     260
ghostclock_ptp_seq_gap_total{node,iface,msg_type}             0
ghostclock_correction_field_ns{node,iface}                    3400
# RTP / 2110 (essence-sınıfı etiketli; per-stream ham veri kolonlu depoda)
ghostclock_rtp_loss_total{node,essence_class}                 0
ghostclock_rtp_pdv_ns{node,essence_class,quantile="0.999"}    420
ghostclock_st2022_7_leg_skew_ns{node,essence_class}           5100
# Health Engine + node sağlığı
ghostclock_health_score{node,iface,leg}                       92
ghostclock_state{node,iface,leg}                              0     # 0=HEALTHY..3=CRITICAL
ghostclock_anomaly_score{node,iface,leg}                      0.12
ghostclock_phc2sys_offset_ns{node}                            35
ghostclock_agent_up{node}                                     1
```
**Kardinalite:** per-stream metrikleri Prometheus'a **koyma** (node × stream yüzlerce);
essence-sınıfı özetle. Ham per-stream/per-Sync → kolonlu depo.

### 12.2 Alarm kuralları (örnek)
```
alert: GM_Holdover_Predicted
  expr: ghostclock_gm_clock_class != 6
        or increase(ghostclock_gm_offset_scaled_log_variance[5m]) > 0
        or ghostclock_gm_time_traceable == 0
  for: 30s
  annotations: { summary: "GM {{$labels.gm_identity}} holdover'a giriyor — offset henüz normal" }

alert: Timing_Degraded
  expr: ghostclock_state >= 2
  annotations: { summary: "{{$labels.node}}/{{$labels.iface}}/{{$labels.leg}} DEGRADED — fault localization tetiklendi" }

alert: ST2022_7_MergeWindow_Risk
  expr: ghostclock_st2022_7_leg_skew_ns > 8000
  for: 5s
  annotations: { summary: "A/B skew {{$value}}ns — merger buffer riski; tek-bacak arızası artık koruyamaz" }

alert: Measurement_Untrusted
  expr: ghostclock_tier_disagreement_ns > 200
  for: 60s
  annotations: { summary: "{{$labels.node}} ölçüm katmanları ayrışıyor — kararlar askıya alındı" }

alert: Node_Integrity
  expr: ghostclock_agent_up == 0 or ghostclock_phc2sys_offset_ns > 100000
```
Panolar: tesis timing genel görünüm · per-GM · per-leaf · per-essence-class · olay
zaman çizelgesi. Olay akışı: L1 → OTLP → L2 → Kafka/MQTT → NOC / ticketing webhook.

---

## 13. Donanım / OS / switch gereksinimleri

Taban kararlar §0.5'te; buradaki tablo bunların teknik detayıdır.

| Bileşen | Gereksinim |
|---------|-----------|
| NIC | HW timestamping + PHC. **Baz (bkz §0.5):** ConnectX-6 Dx/7 (`mlx5`) veya E810 (`ice`) — ikisi de `bpf_xdp_metadata_rx_timestamp` destekler. **XDP-metadata desteklemeyen** (`i40e`/X710, `igb`…) NIC'lerde yalnız userspace `SO_TIMESTAMPING` yolu (yine de çalışır) |
| NIC filtresi | `ethtool -T` → `SOF_TIMESTAMPING_RX_HARDWARE` + `HWTSTAMP_FILTER_ALL` kabul edilmeli (ses+video+PTP hepsi damgalanacak) |
| Kernel-bypass | Medya app'i **DPDK/tam-bypass** ise üretim NIC'inde netdev yok → GhostClock ayrı **mirror/monitoring portuna** bağlanır (§0.5) |
| İdeal | Çift portlu 25/100 GbE (A/B bacak ayrı), donanımda çok-kuyruk, PTM destekli platform (`PTP_SYS_OFFSET_PRECISE`) |
| OS/kernel | **Baz ≥6.1 LTS** (bkz §0.5), hedef 6.6–6.8; `bpf_xdp_metadata_rx_timestamp` için ≥6.3 + sürücü. BTF açık (`CONFIG_DEBUG_INFO_BTF=y`). RHEL 9: userspace-only yol |
| Kütüphane | `libbpf` + CO-RE; `linuxptp` ≥3.1 (ptp4l/phc2sys/ts2phc/pmc, `uds_ro_address`) |
| linuxptp konfig | `time_stamping hardware`, `hwts_filter full`; monitor-only instance için `clientOnly 1` (`<4.0`: `slaveOnly 1`) + `free_running 1` |
| Switch | **Boundary Clock** (§0.5); gNMI/OpenConfig telemetri (iface/LLDP/route/PIM/PTP-port dataset) — Faz 1–4'te yalnız **okuma** |
| PTP profili | SMPTE ST 2059-2 (domain vars. 127; Sync ~8/s; Announce ~2–4/s; E2E request-response delay; one-step **ve** two-step) |
| Kaynak | Node başına ~256–512 MB RAM, 1 housekeeping çekirdeği (NIC'e NUMA-yerel) |

---

## 14. Lab testbed + MVP + yol haritası

### 14.1 Lab testbed
- **3× Linux sunucu.** En az 2 follower node HW-timestamp NIC'li (E810 / ConnectX-6).
- **1× PTP-aware switch** (BC): Arista 7130/7280, Cisco Nexus 9k (PTP), Meinberg,
  veya Mellanox. Yoksa `ptp4l boundary_clock_jbod` ile Linux BC (ASIC BC'yi
  temsil etmez — bilerek not).
- **GM:** ayrık (Meinberg/Evertz/Tektronix) · veya Linux + GPS + `ts2phc` · veya
  yalnız fonksiyonel test için software GM (`ptp4l` server).
- **Ground truth:** ideal = T&M PTP probu (mirror port). İyi = GNSS-disipline PHC'li
  node, PTP-türevi offset'i GPS'e karşı. Yeterli = temiz yolda bilinen-iyi
  `ptp4l`+`phc2sys` + bilinen büyüklükte `netem` enjeksiyonu (5 µs enjekte → ~5 µs ölç).
- **Fault injection:** `tc qdisc netem delay/jitter`, kablo çekme, GM GNSS anteni
  kes, switch PTP kapat, rogue master ekle (BMCA testi), ECMP link flap.

### 14.2 MVP kapsamı
1× Ubuntu 22.04/24.04 + E810/ConnectX-6 + `linuxptp` + TC clsact probu + Rust daemon
+ `SO_TIMESTAMPING` HW t2 + Prometheus/Grafana. Tek node, tek bacak, Tier 0+1.

### 14.3 Yol haritası
| Faz | İçerik | Çıkış kriteri |
|-----|--------|--------------|
| **0** | HW timestamp + PHC doğrulama | `ethtool -T` OK; `PTP_SYS_OFFSET_PRECISE` çalışıyor; `phc2sys` referansıyla hedef ns bandı; PHC frekans stabilitesi (saatlerce Allan) |
| **1** | `ptp4l`/`pmc` telemetri (Tier 0) + Tier 1 yeniden-hesap + 72 saat baseline | Skor **hesaplanıyor ama karar vermiyor** (shadow) |
| **2** | eBPF/TC paket probu + RTP monitör + Announce GM parse | PTP+RTP alan çıkarımı doğru; CPU < %1/çekirdek; GM `clockClass` pasif okunuyor |
| **3** | Health Engine + fingerprint + durum makinesi + Tier 2 monitor-only ptp4l | Shadow 2–4 hafta; precision/recall ölçüldü; yanlış-pozitif hedefte |
| **4** | Merkezi korelasyon + fault localization + fabric telemetri feed | 4+ node; "hangi switch/GM/host/bacak" doğru lokalizasyon oranı; ECMP olayları bastırılıyor |
| **5** | L3 remediation danışmanı | Önce öneri; güvenlik incelemesi sonrası operatör-onaylı, blast-radius sınırlı, kill-switch'li otomasyon |

> **Ajanın kendi rollout'u:** yeni BPF programı / ajan sürümü filoya **canary +
> kademeli** (önce 1 node, sonra 1 rack, sonra tümü) yayılır; her aşamada
> `bpftool prog show` hash doğrulaması + ölçüm katmanı uyumu (`tier_disagreement`)
> kontrolü. Geri alma tek komut.

---

## 15. Doğrulama / test planı

| Test | Yöntem | Beklenen |
|------|--------|----------|
| HW timestamp doğruluğu | `ptp4l -m` + `phc2sys -m` referansı; PPS loopback | offset farkı hedef ns bandında |
| Ölçüm bağımsızlığı | Üretim servo'yu bilerek yanlış konfigür et (aşırı filtre) | Tier 1/2 sapmayı yakalar; `Measurement_Untrusted` |
| Jitter injection | `tc qdisc add dev ethX root netem delay 20us 15us` (primary) | SUSPECT→DEGRADED; otomatik switch **YOK** |
| GM holdover | GM GNSS anteni kes → `clockClass` 6→7 | `GM_Holdover_Predicted` offset bozulmadan **önce** |
| Asimetri | TX/RX yollarına farklı `netem delay` | `meanPathDelay` sıçraması + `asymmetry_score` düşüşü |
| ECMP rehash | Fabric link flap + eşzamanlı asimetri | Korelasyon meşru sayar, alarm bastırır/düşük öncelik |
| 2022-7 skew | A/B bacağa farklı gecikme | `ST2022_7_MergeWindow_Risk` |
| Essence-sınıfı | Aynı bozulmayı ses ve video akışında ölç | Ses eşiği daha erken tetiklenir |
| Yük | 100+ multicast akış | CPU/mem bütçesi korunur, olay kaybı yok |
| Fault localization | Tek switch'e fault inject | Korelasyon doğru switch'i işaret eder + kanıt |
| Yanlış-pozitif | Shadow, 2–4 hafta, gerçek trafik | < 1 hatalı DEGRADED / hafta |
| Kill-switch | Otomasyon açıkken bayrağı çevir | Bir kontrol döngüsünde observe-only |

---

## 16. v1 kod artefaktları — ne kalır, ne değişir

| v1 dosyası | Karar | Spesifik değişiklik |
|------------|-------|---------------------|
| `ptp_probe.bpf.c` | **Kalır, rolü daralır** | Ortak başlık byte-offset parse (§5.1); one-step **ve** two-step (Sync↔Follow_Up `(seqId,sourcePortIdentity)` eşleştir); **Announce**: `clockClass`/`accuracy`/`offsetScaledLogVariance`/`priority1/2`/`grandmasterIdentity`/`stepsRemoved`/`timeSource` + header `flagField` bitleri; `domainNumber` filtre; Signaling(0xC)+unicast; RTP başlık parse + per-SSRC `PERCPU_HASH` (last-seq, IAT log-histogram, lost/reorder/dup); HW ts: `bpf_xdp_metadata_rx_timestamp()` varsa, yoksa ktime + userspace `SO_TIMESTAMPING` eşleme; `bpf_ktime_get_ns()` yalnız patoloji etiketi |
| Rust Kalman tracker | **Kalır, girdisi değişir** | Girdi: **HW RX t2 + `ptp4l` offsetFromMaster + (ops.) monitor-only offset**, ham kernel ts değil. Kalman yalnız faz/frekans yumuşatma; **karar Health Engine'de**. Modüller: `tc`/`xdp`, `hwts`, `ptp4l`, `shadow_ptp`, `fuse`, `baseline` (MAD/EWMA/CUSUM), `state`, `export` (OTLP+Prometheus), `topo` |
| Go switchover controller | **Yeniden çerçevelenir** | `remediation-advisor`: `policy` (tip/kapsam enable, güven kapısı, blast-radius, freeze), `dryrun`, `actuate` (gNMI/NETCONF, dar-kapsam), `rollback`, `audit` (imzalı append-only), `killswitch`. `PreActionValidation` → **her iki 2022-7 bacağı** sağlıklı + yedek GM mevcut + change-freeze yok. Tek-metrik tetik kaldırıldı |
| Prometheus/Grafana | **Genişler** | §12 metrik seti (PHC + ptp4l + monitor-only + eBPF patoloji + RTP + health + node-integrity); kardinalite ayrımı; yeni alarmlar |

---

## 17. Açık sorular ve risk kaydı

§0.5'teki 5 taban karar bu tablonun ilk satırlarını **kapatır**; site keşfinde
yalnız "doğrulama" kalır. Geri kalanlar gerçek açık risklerdir.

| # | Risk / açık soru | Durum | Etki / azaltma |
|---|------------------|-------|----------------|
| 1 | NIC ailesi + `xdp_metadata` desteği | **Karar verildi (§0.5):** `mlx5`/`ice`. Site'de doğrula | Farklı NIC → userspace-only yol; mimari değişmez |
| 2 | Switch remediation API | **Karar verildi (§0.5):** gNMI/OC + broadcast-controller danışmanlığı | Controller yoksa + gNMI-write kısıtlı → Faz 5 PoC |
| 3 | Kernel taban sürümü | **Karar verildi (§0.5):** ≥6.1; RHEL9 userspace-only | TC+userspace varsayılanı bloklamayı önler |
| 4 | Yanlış-pozitif politikası | **Karar verildi (§0.5):** advisory + otomasyon SLO kapıları | Ops farklı SLO dayatırsa sayılar güncellenir |
| 5 | PTP topolojisi (BC/tek-domain/çift-GM) | **Varsayıldı (§0.5).** Site'de doğrula | TC-only / çok-domain → §5.4 modeli + config genişletme |
| 6 | `hwts_filter full` / `FILTER_ALL` her NIC modelinde kabul | **Açık** | Deploy öncesi model başına test; ret ederse o node userspace-only |
| 7 | ECMP path churn'ün asimetri gibi görünmesi | **Açık** | Fabric telemetri feed'i (gNMI subscribe) yoksa yanlış-pozitif artar |
| 8 | XDP attach kararlılığı (sürücü/kernel) | **Azaltıldı** | Varsayılan TC clsact; XDP opt-in + sürücü allowlist |
| 9 | Monitor-only ptp4l (domain'de ekstra saat) politik kabul | **Açık** | Tier 2 opsiyonel; ops onayı; kapatılabilir |
| 10 | Segment saat topolojisi envanteri | **Açık** | Site topoloji envanteri gerekir; yanlışsa CF/offset mantığı yanlış tetikler |
| 11 | Essence-sınıfı (özellikle AES67 ses) eşik kalibrasyonu | **Açık** | Baseline'da per-essence-class ayrı ölçüm zorunlu |
| 12 | L3 remediation yolu güvenlik incelemesi | **Açık** | Faz 5 ön-koşulu; observe-only'den çıkış izni |
| 13 | Ground truth kaynağı (T&M probu / GNSS) bring-up'ta var mı | **Açık** | Yoksa bilinen-büyüklük `netem` enjeksiyonu ile dolaylı doğrulama |

---

## 18. Konumlandırma — ne yerine geçer, ne yerine geçmez

**GhostClock =** host-tarafı, dağıtık, **varsayılan-pasif** gözlemlenebilirlik +
ön-arıza danışmanlığı.

| Yerine **geçmez** | Neden |
|-------------------|-------|
| GM kümesi ve yedekliliği | Ayrı, sertifikalı sistem |
| `ptp4l` / `phc2sys` | Onları tüketir |
| Otoritatif ağ-tarafı PTP ölçüm cihazı (T&M probu / RP 2059-15 cihazı) | O referanstır; GhostClock **uç-nokta kapsamı + çoklu-node korelasyonu** ekler — tek prob bunu veremez |
| SMPTE ST 2022-7 | O zaten medyayı korur; GhostClock **açıklar ve lokalize eder** |

| **Tamamlar** | Nasıl |
|--------------|-------|
| RP 2059-15 (birleşik PTP izleme) | Sinyal setini her uç noktada uygular ve füze eder |
| RP 2129 (media-over-IP izleme) | RTP kaybı/IAT/paket-hızı metriklerini PTP ile birlikte korele eder |

**Maliyet çerçevesi (dürüst):** "$200K tasarruf" gibi manşet sayı **yok**. Ölçülebilir
KPI: lokalize etme süresi (MTTL) saatlerden saniyelere; kapsam prob sayısıyla değil
sunucu sayısıyla ölçeklenir; holdover/asimetri on-air etkiden önce yakalanır. Gerçek
tasarruf tesisin olay geçmişine bağlıdır — shadow-mode'da ölçülüp raporlanır.

---

## 19. Tek cümlelik özet

**eBPF/TC** paket patolojisini ve (Announce parse'ıyla) GM kalite trendini pasif
görür · **NIC PHC + `SO_TIMESTAMPING`** gerçek zamanı verir · **`linuxptp` (+ ops.
monitor-only instance)** servo/PTP state'ini ve bağımsız ikinci offset'i verir ·
**RTP/2110 monitör** yayının etkilenip etkilenmediğini essence-sınıfı bazında görür ·
**SMPTE ST 2022-7** medya yolunu zaten korur · **GhostClock Health Engine + Korelasyon
Motoru** bunların arasında kanıtlı neden-sonuç kurar, arızayı yayına yansımadan
**lokalize eder ve önerir** — üretim ağına dokunmak yalnız politika-kapılı,
kill-switch'li L3'ün işidir.

---

## 20. Referanslar

- **SMPTE ST 2059-1 / ST 2059-2** — Broadcast'te IEEE 1588 PTP profili (epoch, domain, mesaj hızları)
- **SMPTE ST 2110-10 / -21 / -30 / -40** — Sistem zamanlama modeli / sender timing & PDV / ses (AES67) / ANC
- **SMPTE ST 2022-7** — Seamless protection switching (çift-yol yedeklilik, path differential)
- **SMPTE RP 2059-15** — ST 2059-2 PTP ağ/cihaz birleşik izleme
- **SMPTE RP 2129** — Media-over-IP izleme (RTP kaybı, IAT/jitter, paket hızı)
- **IEEE 1588-2008 / 1588-2019** — Precision Time Protocol v2 / v2.1 (mesaj formatları §13)
- **IETF RFC 8173** — PTP için YANG veri modeli
- **AES67** — Ses-over-IP birlikte çalışabilirlik (link offset, paket süresi)
- **Linux kernel** — `Documentation/networking/timestamping.rst`; `SO_TIMESTAMPING`;
  `PTP_SYS_OFFSET_PRECISE`; XDP RX metadata (`bpf_xdp_metadata_rx_timestamp`)
- **linuxptp** — `ptp4l(8)`, `phc2sys(8)`, `ts2phc(8)`, `pmc(8)`, `default.cfg`
- **JT-NM TR-1001 / VSF TR-05** — Tesis dağıtım ve 2022-7 pratiği
