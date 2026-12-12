//! Ajan durumu: eBPF olaylarını doğru bacağa yönlendirir, periyodik füzyon yapar.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ghostclock_core::abi::{GcEvent, GC_EV_PTP, GC_EV_RTP_FLUSH, GC_PTP_ANNOUNCE, GC_PTP_SYNC};
use ghostclock_core::calibrate::Calibrator;
use ghostclock_core::config::{Config, Leg};
use ghostclock_core::event::HealthEvent;
use ghostclock_core::pipeline::LegPipeline;
use ghostclock_core::rtp::RtpTracker;
use tracing::{debug, error, info, warn};

use crate::export::Exporter;
use crate::hwts::{tier1_offset_ns, HwTimestamper, TimestampSource};
use crate::sources::{IfaceSources, Ptp4lSource};

struct Lane {
    pipeline: LegPipeline,
    sources: IfaceSources,
    pub calibrator: Calibrator,
}

pub struct Agent {
    node_id: String,
    lanes: Vec<Lane>,
    rtp: RtpTracker,
    pub exporter: Exporter,
}

impl Agent {
    pub fn new(cfg: &Config, exporter: Exporter) -> Result<Self> {
        let domain = cfg.ptp_domains.first().copied().unwrap_or(0);
        let mut lanes = Vec::new();
        for (i, iface) in cfg.interfaces.iter().enumerate() {
            let ifindex = nix::net::if_::if_nametoindex(iface.name.as_str())
                .with_context(|| format!("arayüz bulunamadı: {}", iface.name))?;
            // Tier 0/2 `[ptp4l]` tanımı ilk arayüze aittir; diğer bacaklar
            // kendi `uds_ro`'sunu verir.
            let tier0_path = iface
                .uds_ro
                .as_deref()
                .or((i == 0).then_some(cfg.ptp4l.uds_ro.as_str()));
            let tier2_path = cfg.ptp4l.monitor_uds.as_deref().filter(|_| i == 0);
            let hwts = match HwTimestamper::open(&iface.name) {
                Ok(h) => Some(h),
                Err(e) => {
                    warn!("Tier 1 ({}) açılamadı: {e:#}", iface.name);
                    None
                }
            };
            lanes.push(Lane {
                pipeline: LegPipeline::new(
                    &iface.name,
                    iface.leg,
                    cfg.thresholds.clone(),
                    cfg.essence_limits,
                ),
                sources: IfaceSources {
                    ifindex,
                    tier0: tier0_path.map(|p| Ptp4lSource::new("Tier 0", p, domain)),
                    tier2: tier2_path.map(|p| Ptp4lSource::new("Tier 2", p, domain)),
                    hwts,
                },
                calibrator: Calibrator::new(),
            });
        }
        Ok(Self {
            node_id: cfg.node_id.clone(),
            lanes,
            rtp: RtpTracker::new(),
            exporter,
        })
    }

    /// Bir ringbuf turundaki PTP olayları. Soketler olaylardan SONRA boşaltılır
    /// ki aynı Sync'in t2'si eşleştirmeden önce hazır olsun.
    pub fn handle_events(&mut self, events: &[GcEvent]) {
        for lane in &mut self.lanes {
            lane.sources.drain_hwts();
        }
        for ev in events.iter().filter(|e| e.kind == GC_EV_PTP) {
            let Some(lane) = self
                .lanes
                .iter_mut()
                .find(|l| l.sources.ifindex == ev.ifindex)
            else {
                continue;
            };
            // SAFETY: kind == GC_EV_PTP ise eBPF union'ın `ptp` kolunu doldurur.
            let p = unsafe { ev.body.ptp };
            debug!("PTP: msg_type={:#x} seq={}", p.msg_type, p.sequence_id);
            if let Some((port, seq, t1)) = lane.pipeline.on_ptp(&p) {
                let mpd = lane.sources.mean_path_delay_ns();
                let stamp = lane
                    .sources
                    .hwts
                    .as_mut()
                    .and_then(|h| h.take(port, seq, GC_PTP_SYNC));
                if let Some((t2, source)) = stamp {
                    let off = tier1_offset_ns(t2, t1, mpd);
                    debug!("Tier1: seq={seq} t1={t1} t2={t2} ({source:?}) -> offset={off}ns");
                    // Yazılım damgası farklı saat alanında ve µs gürültülüdür;
                    // füzyona girerse ölçümü "güvenilmez" yapıp durumu dondurur.
                    if source == TimestampSource::Hardware {
                        lane.pipeline.set_tier1_offset(off);
                    }
                }
            }
            if p.msg_type == GC_PTP_ANNOUNCE {
                self.exporter.publish_gm(
                    &self.node_id,
                    p.gm_identity,
                    p.gm_clock_class,
                    p.gm_offset_scaled_log_variance,
                    (p.flag_field & 0x0010) != 0,
                );
            }
        }
    }

    /// RTP sayaçlarından bir pencere kapat.
    pub fn handle_rtp(&mut self, flushes: &[GcEvent]) {
        for lane in &mut self.lanes {
            lane.pipeline.begin_rtp_window();
        }
        for ev in flushes.iter().filter(|e| e.kind == GC_EV_RTP_FLUSH) {
            // SAFETY: kind == GC_EV_RTP_FLUSH ise `rtp` kolu doldurulmuştur.
            let cur = unsafe { ev.body.rtp };
            let Some(w) = self.rtp.update(&cur) else {
                continue;
            };
            debug!(
                "RTP: ssrc={:#x} leg={} essence={} recv={} lost={} reorder={} pdv={:?} skew={:?}",
                w.ssrc, w.leg, w.essence, w.recv, w.lost, w.reorder, w.pdv_ns, w.leg_skew_ns
            );
            self.exporter.count_rtp(&self.node_id, &w);
            let idx = self
                .lanes
                .iter()
                .position(|l| l.pipeline.leg.as_abi() == w.leg)
                .unwrap_or(0);
            if let Some(lane) = self.lanes.get_mut(idx) {
                lane.pipeline.on_rtp(&w);
            }
        }
        for lane in &mut self.lanes {
            lane.pipeline.end_rtp_window();
        }
    }

    pub fn poll_ptp4l(&mut self) {
        for lane in &mut self.lanes {
            lane.sources.poll_ptp4l();
        }
    }

    /// Her bacak için füzyon + durum. Dönüş: L2'ye gönderilecek olaylar.
    pub fn tick(&mut self) -> Vec<HealthEvent> {
        let now = Instant::now();
        let ts_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let mut events = Vec::new();
        for lane in &mut self.lanes {
            let tier0 = lane
                .sources
                .tier0
                .as_ref()
                .and_then(|s| s.snapshot.as_ref());
            let tier2 = lane
                .sources
                .tier2
                .as_ref()
                .and_then(|s| s.snapshot.as_ref());
            let report = lane.pipeline.tick(tier0, tier2, now);
            lane.calibrator
                .push(report.out.offset_ns, report.out.confidence);
            self.exporter
                .publish(&self.node_id, &lane.pipeline, &report);
            if let Some(tr) = &report.transition {
                let line = format!(
                    "[{}] {}→{} {} — offset={}±{}ns health={:.0} conf={:.2}",
                    lane.pipeline.iface,
                    tr.from.as_str(),
                    tr.to.as_str(),
                    tr.evidence.join("; "),
                    report.out.offset_ns,
                    report.out.offset_conf_ns,
                    report.out.health,
                    report.out.confidence
                );
                if tr.to > tr.from {
                    error!("{line}");
                } else {
                    info!("{line}");
                }
            }
            events.push(
                lane.pipeline
                    .health_event(&self.node_id, &report, ts_unix_ms),
            );
        }
        events
    }

    /// Her bacağın baseline'ından eşik önerisi (mimari §7).
    pub fn calibration_report(&self, floor_ns: i64, k: f64, min_samples: usize) -> String {
        let mut out = String::new();
        for lane in &self.lanes {
            let leg = match lane.pipeline.leg {
                Leg::A => "A",
                Leg::B => "B",
                Leg::Unknown => "unknown",
            };
            out.push_str(&format!("# --- {} (leg {leg}) ---\n", lane.pipeline.iface));
            match lane.calibrator.propose(floor_ns, k, min_samples) {
                Some(p) => out.push_str(&p.to_toml()),
                None => out.push_str("# yetersiz ölçüm: eşik önerilmedi\n"),
            }
        }
        out
    }
}
