//! Ajan durumu: eBPF olaylarını doğru bacağa yönlendirir, periyodik füzyon yapar.

use std::time::Instant;

use anyhow::{Context, Result};
use ghostclock_core::abi::{GcEvent, GC_EV_PTP, GC_EV_RTP_FLUSH, GC_PTP_ANNOUNCE, GC_PTP_SYNC};
use ghostclock_core::calibrate::Calibrator;
use ghostclock_core::config::{Config, IfaceCfg, Leg};
use ghostclock_core::event::HealthEvent;
use ghostclock_core::pipeline::{LegPipeline, Report};
use ghostclock_core::rolling::RollingQuantile;
use ghostclock_core::rtp::RtpTracker;
use ghostclock_core::sample_log::{RtpStreamSample, Sample};
use tracing::{debug, error, info, warn};

use crate::export::{Exporter, Ptp4lCounters};
use crate::hwts::{tier1_offset_ns, HwTimestamper, TimestampSource};
use crate::phc::{PhcClock, PHC_READINGS};
use crate::recal::load_rolling;
use crate::record::{unix_ms, Recorder};
use crate::sources::{IfaceSources, Ptp4lSource};

const NS_PER_SEC: i64 = 1_000_000_000;

pub struct Lane {
    pub pipeline: LegPipeline,
    sources: IfaceSources,
    calibrator: Calibrator,
    /// Yalnız yeniden kalibrasyon açıksa.
    pub rolling: Option<RollingQuantile>,
    phc: Option<PhcClock>,
    phc_failing: bool,
    counters: Ptp4lCounters,
}

pub struct Agent {
    node_id: String,
    pub lanes: Vec<Lane>,
    rtp: RtpTracker,
    pub exporter: Exporter,
    recorder: Recorder,
    phc_utc_offset_ns: i64,
}

impl Agent {
    pub fn new(cfg: &Config, exporter: Exporter) -> Result<Self> {
        let now_ms = unix_ms();
        let lanes = cfg
            .interfaces
            .iter()
            .enumerate()
            .map(|(i, iface)| Lane::new(cfg, i, iface, now_ms))
            .collect::<Result<Vec<_>>>()?;
        let recorder = Recorder::open(&cfg.storage, now_ms, Instant::now())
            .context("örnek kaydı açılamadı")?;
        Ok(Self {
            node_id: cfg.node_id.clone(),
            lanes,
            rtp: RtpTracker::new(),
            exporter,
            recorder,
            phc_utc_offset_ns: cfg.phc.utc_offset_s.saturating_mul(NS_PER_SEC),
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
            if self.recorder.rtp {
                let ts = unix_ms();
                let sample = RtpStreamSample::from_window(&self.node_id, &w, ts);
                self.recorder.write(ts, &Sample::Rtp(sample));
            }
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

    /// ptp4l datasetlerini ve PHC farkını oku.
    pub fn poll_ptp4l(&mut self) {
        for lane in &mut self.lanes {
            lane.sources.poll_ptp4l();
            if let Some(snap) = lane.sources.tier0_snapshot() {
                let iface = &lane.pipeline.iface;
                self.exporter
                    .publish_ptp4l(&self.node_id, iface, snap, &mut lane.counters);
            }
            lane.read_phc(&self.exporter, &self.node_id, self.phc_utc_offset_ns);
        }
    }

    /// Her bacak için füzyon + durum. Dönüş: L2'ye gönderilecek olaylar.
    pub fn tick(&mut self) -> Vec<HealthEvent> {
        let now = Instant::now();
        let ts_unix_ms = unix_ms();
        let trusted = self.recorder.clock_trusted(ts_unix_ms, now);
        let mut events = Vec::new();
        for lane in &mut self.lanes {
            let report = lane.fuse(now);
            self.exporter
                .publish(&self.node_id, &lane.pipeline, &report);
            log_transition(&lane.pipeline.iface, &report);
            // Yalnız yeni ve gerçek bir ölçüm kayda ve histograma girer.
            if report.out.fresh && report.out.confidence > 0.0 {
                if let Some(r) = lane.rolling.as_mut() {
                    r.set_eviction_hold(!trusted);
                    let abs = report.out.offset_ns.unsigned_abs();
                    r.push(abs, (ts_unix_ms / 1000) as i64);
                }
                let sample = lane
                    .pipeline
                    .telemetry_sample(&self.node_id, &report, ts_unix_ms);
                self.recorder.write(ts_unix_ms, &Sample::Ptp(sample));
            }
            if let Some(r) = &lane.rolling {
                self.exporter.publish_recalibration_samples(
                    &self.node_id,
                    &lane.pipeline.iface,
                    r.count(),
                );
            }
            events.push(
                lane.pipeline
                    .health_event(&self.node_id, &report, ts_unix_ms),
            );
        }
        self.recorder.flush_if_due(now);
        if let Some(errors) = self.recorder.write_errors() {
            self.exporter.publish_storage_errors(&self.node_id, errors);
        }
        self.exporter.heartbeat();
        events
    }

    /// Kapanışta tamponda kalan örnekleri diske yaz.
    pub fn flush_samples(&mut self) {
        self.recorder.flush();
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

impl Lane {
    fn new(cfg: &Config, index: usize, iface: &IfaceCfg, now_ms: u64) -> Result<Self> {
        let domain = cfg.ptp_domains.first().copied().unwrap_or(0);
        let ifindex = nix::net::if_::if_nametoindex(iface.name.as_str())
            .with_context(|| format!("arayüz bulunamadı: {}", iface.name))?;
        // Tier 0/2 `[ptp4l]` tanımı ilk arayüze aittir; diğer bacaklar
        // kendi `uds_ro`'sunu verir.
        let tier0_path = iface
            .uds_ro
            .as_deref()
            .or((index == 0).then_some(cfg.ptp4l.uds_ro.as_str()));
        let tier2_path = cfg.ptp4l.monitor_uds.as_deref().filter(|_| index == 0);
        let hwts = HwTimestamper::open(&iface.name)
            .map_err(|e| warn!("Tier 1 ({}) açılamadı: {e:#}", iface.name))
            .ok();
        let phc = iface.phc.as_deref().and_then(|path| {
            PhcClock::open(path)
                .map_err(|e| warn!("phc2sys izleme ({}) kapalı: {e:#}", iface.name))
                .ok()
        });
        let recal = &cfg.recalibration;
        let rolling = recal
            .enabled
            .then(|| load_rolling(&recal.state_dir, &iface.name, recal.window_days, now_ms));
        Ok(Self {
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
            rolling,
            phc,
            phc_failing: false,
            counters: Ptp4lCounters::default(),
        })
    }

    fn fuse(&mut self, now: Instant) -> Report {
        let tier2 = self
            .sources
            .tier2
            .as_ref()
            .and_then(|s| s.snapshot.as_ref());
        let report = self
            .pipeline
            .tick(self.sources.tier0_snapshot(), tier2, now);
        self.calibrator
            .push(report.out.offset_ns, report.out.confidence);
        report
    }

    /// `(PHC − UTC ofseti) − CLOCK_REALTIME`: phc2sys'in bıraktığı hata.
    fn read_phc(&mut self, exporter: &Exporter, node: &str, utc_offset_ns: i64) {
        let Some(phc) = &self.phc else {
            return;
        };
        match phc.read(PHC_READINGS) {
            Ok((offset, delay)) => {
                self.phc_failing = false;
                let error = offset.saturating_sub(utc_offset_ns);
                exporter.publish_phc(node, &self.pipeline.iface, error, delay);
            }
            Err(e) if !self.phc_failing => {
                self.phc_failing = true;
                warn!("PHC okunamadı ({}): {e:#}", self.pipeline.iface);
            }
            Err(_) => {}
        }
    }
}

fn log_transition(iface: &str, report: &Report) {
    let Some(tr) = &report.transition else {
        return;
    };
    let line = format!(
        "[{iface}] {}→{} {} — offset={}±{}ns health={:.0} conf={:.2}",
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
