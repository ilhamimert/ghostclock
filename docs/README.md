# docs/

| Doküman | İçerik |
|---------|--------|
| [`mimari.md`](mimari.md) | tasarım dokümanı (v2.3). Hedefi anlatır; uygulanmayanlar için kök [`README`](../README.md#bilinen-sınırlar) |
| [`northbound.md`](northbound.md) | webhook, OTLP logları, bakım pencereleri |
| [`fabric.md`](fabric.md) | switch syslog toplayıcısı |

## Kod ↔ mimari eşlemesi

| Kod | Görev | Mimari |
|-----|-------|--------|
| [`bpf/ptp_probe.bpf.c`](../bpf/ptp_probe.bpf.c), [`bpf/ptp_probe.h`](../bpf/ptp_probe.h) | TC ingress probu: PTP, Signaling, RTP | §5.1, §16 |
| [`core/src/abi.rs`](../core/src/abi.rs) | çekirdek ↔ kullanıcı alanı yapıları | §5.1 |
| [`daemon/src/tc.rs`](../daemon/src/tc.rs), [`daemon/build.rs`](../daemon/build.rs) | yükleme, ringbuf, nesne özeti | §4.2, §11.5 |
| [`daemon/src/hwts.rs`](../daemon/src/hwts.rs), [`core/src/sync_correlate.rs`](../core/src/sync_correlate.rs) | Tier 1 soket damgası ve t1/t2 eşleştirme | §2, §3 |
| [`core/src/ptp4l.rs`](../core/src/ptp4l.rs), [`daemon/src/ptp4l_client.rs`](../daemon/src/ptp4l_client.rs), [`daemon/src/sources.rs`](../daemon/src/sources.rs) | Tier 0 / Tier 2 yönetim sorguları | §3, §5.2, §5.3 |
| [`linuxptp/`](../linuxptp) | `ptp4l` yapılandırma örnekleri (monitor-only dahil) | §5.3 |
| [`core/src/phc.rs`](../core/src/phc.rs), [`daemon/src/phc.rs`](../daemon/src/phc.rs) | PHC ↔ sistem saati | §2.2, §5.2 |
| [`core/src/fuse.rs`](../core/src/fuse.rs), [`core/src/baseline.rs`](../core/src/baseline.rs) | Time Health Engine, MAD / CUSUM | §6, §7.3 |
| [`core/src/gm.rs`](../core/src/gm.rs), [`core/src/msg_health.rs`](../core/src/msg_health.rs), [`core/src/rtp.rs`](../core/src/rtp.rs) | GM, ileti ve RTP sağlığı | §5.5, §6.3 |
| [`core/src/calibrate.rs`](../core/src/calibrate.rs), [`core/src/rolling.rs`](../core/src/rolling.rs), [`daemon/src/recal.rs`](../daemon/src/recal.rs) | kalibrasyon ve yeniden kalibrasyon | §7 |
| [`core/src/state.rs`](../core/src/state.rs), [`core/src/pipeline.rs`](../core/src/pipeline.rs) | durum makinesi, bacak hattı | §8, §9 |
| [`core/src/sample_log.rs`](../core/src/sample_log.rs), [`daemon/src/record.rs`](../daemon/src/record.rs), [`core/src/clock_guard.rs`](../core/src/clock_guard.rs) | ham örnek kaydı, saat sıçraması koruması | §12 |
| [`link/src/`](../link/src) | mTLS taşıma | §11.2 |
| [`correlator/src/engine.rs`](../correlator/src/engine.rs), [`correlator/src/maintenance.rs`](../correlator/src/maintenance.rs) | lokalizasyon, bastırma | §10 |
| [`correlator/src/advisor.rs`](../correlator/src/advisor.rs), [`correlator/src/audit.rs`](../correlator/src/audit.rs) | öneri kapıları, denetim kaydı | §11.3 |
| [`correlator/src/notify.rs`](../correlator/src/notify.rs), [`correlator/src/otlp.rs`](../correlator/src/otlp.rs) | kuzey yönü bildirim | §12 |
| [`fabric/src/`](../fabric/src) | syslog → fabric olayı | §10.1 |
| [`daemon/src/export.rs`](../daemon/src/export.rs) | Prometheus metrikleri | §12.1 |
| [`scripts/inject-fault.sh`](../scripts/inject-fault.sh) | lab arıza enjeksiyonu | §15 |

## Kurulum varlıkları (`deploy/`)

- Yapılandırma örnekleri: [`ghostclock.toml`](../deploy/ghostclock.toml),
  [`correlator.toml`](../deploy/correlator.toml), [`fabric.toml`](../deploy/fabric.toml)
- systemd: [`ghostclock.service`](../deploy/ghostclock.service),
  [`ghostclock-correlator.service`](../deploy/ghostclock-correlator.service),
  [`ghostclock-fabric.service`](../deploy/ghostclock-fabric.service)
- udev: [`99-ghostclock-ptp.rules`](../deploy/99-ghostclock-ptp.rules)
- Gözlemlenebilirlik: [`prometheus-rules.yml`](../deploy/prometheus-rules.yml),
  [`grafana/`](../deploy/grafana), [`otel-collector.yaml`](../deploy/otel-collector.yaml)

Saf mantık (`core/`) ile OS / eBPF bağlayıcı kodu (`daemon/`) ayrı crate'lerdir.
