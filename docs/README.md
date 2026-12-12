# docs/

Mimari dokümanlar repo kökünün bir üstünde tutuluyor:

- [`../../ghostclock-mimari-v2.md`](../../ghostclock-mimari-v2.md) — **güncel** tam mimari (v2.3)
- [`../../silent_ghost_architecture.md`](../../silent_ghost_architecture.md) — v1 (naif, tarihsel referans)

Kod ↔ mimari eşlemesi:

| Kod | Mimari bölüm |
|-----|--------------|
| `bpf/ptp_probe.bpf.c`, `bpf/ptp_probe.h` | §5.1 (eBPF paket probu), §16 |
| `daemon/src/hwts.rs` | §2.2–2.3 (HW timestamp), §3 Tier 1 |
| `core/src/ptp4l.rs` | §5.2 Tier 0 |
| `daemon/src/shadow_ptp.rs`, `linuxptp/ptp4l-monitor.conf` | §3 Tier 2, §5.3 |
| `core/src/baseline.rs` | §6.2, §7.3 |
| `core/src/fuse.rs` | §5–6 (Time Health Engine) |
| `core/src/state.rs` | §8 (durum makinesi) |
| `daemon/src/export.rs`, `deploy/prometheus-rules.yml` | §12 |
| `deploy/ghostclock.service` | §4.2, §11.1 (privilege) |
| `scripts/inject-fault.sh` | §15 (test planı) |

Not: saf mantık (`core/`) ile OS/eBPF glue kodu (`daemon/`) ayrı Cargo crate'leri
— bkz. `../README.md` "Cargo workspace" bölümü.
