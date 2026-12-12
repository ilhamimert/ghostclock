//! Arayüz (ST 2022-7 bacağı) başına işlem hattı: olaylar → füzyon → durum.

use std::collections::HashSet;
use std::time::Instant;

use crate::abi::{GcPtpEvent, PortIdentity, GC_PTP_FOLLOW_UP, GC_PTP_SYNC};
use crate::config::{EssenceLimits, Leg, Thresholds};
use crate::event::{HealthEvent, Signals};
use crate::fuse::{FusedOutput, HealthEngine, TickInput};
use crate::ptp4l::Ptp4lSnapshot;
use crate::rtp::RtpWindow;
use crate::state::{Inputs, StateMachine, Transition};
use crate::sync_correlate::correction_ns;

const MAX_REORDER: u32 = 2;
const MIN_SYNC_PDV_SAMPLES: u32 = 4;

/// Son RTP penceresinin özeti.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtpSummary {
    pub lost: u32,
    pub pdv_ns: Option<u64>,
    pub leg_skew_ns: Option<i64>,
    pub degraded: bool,
}

/// Sync paketlerinin (varış − t1) yayılımı. Varış damgası yazılım saatidir:
/// mutlak değer değil yalnız DEĞİŞKENLİK anlamlıdır.
#[derive(Debug, Clone, Copy, Default)]
struct Spread {
    min: i64,
    max: i64,
    n: u32,
}

impl Spread {
    fn push(&mut self, x: i64) {
        if self.n == 0 {
            (self.min, self.max) = (x, x);
        }
        self.min = self.min.min(x);
        self.max = self.max.max(x);
        self.n += 1;
    }
}

pub struct Report {
    pub out: FusedOutput,
    pub inputs: Inputs,
    pub transition: Option<Transition>,
    pub rtp: RtpSummary,
    pub sync_pdv_ns: Option<u64>,
}

pub struct LegPipeline {
    pub iface: String,
    pub leg: Leg,
    engine: HealthEngine,
    machine: StateMachine,
    thresholds: Thresholds,
    limits: EssenceLimits,
    rtp: RtpSummary,
    rtp_streams: HashSet<u32>,
    rtp_seen_now: HashSet<u32>,
    sync_spread: Spread,
    last_correction_ns: i64,
    tier1_offset_ns: Option<i64>,
}

impl LegPipeline {
    pub fn new(iface: &str, leg: Leg, thresholds: Thresholds, limits: EssenceLimits) -> Self {
        Self {
            iface: iface.to_owned(),
            leg,
            engine: HealthEngine::new(thresholds.degraded_offset_ns),
            machine: StateMachine::new(thresholds.clone()),
            thresholds,
            limits,
            rtp: RtpSummary::default(),
            rtp_streams: HashSet::new(),
            rtp_seen_now: HashSet::new(),
            sync_spread: Spread::default(),
            last_correction_ns: 0,
            tier1_offset_ns: None,
        }
    }

    pub fn engine(&self) -> &HealthEngine {
        &self.engine
    }

    pub fn last_correction_ns(&self) -> i64 {
        self.last_correction_ns
    }

    pub fn state(&self) -> crate::state::HealthState {
        self.machine.state()
    }

    /// Dönüş: `HealthEngine::on_ptp_event` ile aynı (Tier 1 eşleştirmesi için).
    pub fn on_ptp(&mut self, ev: &GcPtpEvent) -> Option<(PortIdentity, u16, i64)> {
        if ev.msg_type == GC_PTP_SYNC || ev.msg_type == GC_PTP_FOLLOW_UP {
            self.last_correction_ns = correction_ns(ev.correction_field);
        }
        let resolved = self.engine.on_ptp_event(ev);
        if let Some((_, _, t1)) = resolved {
            if let Some(arrival) = self.engine.last_sync_arrival_ns() {
                self.sync_spread.push(arrival as i64 - t1);
            }
        }
        resolved
    }

    pub fn set_tier1_offset(&mut self, offset_ns: i64) {
        self.tier1_offset_ns = Some(offset_ns);
    }

    /// Bir RTP drenaj turu başlat; ardından her akış için `on_rtp`, sonda
    /// `end_rtp_window`.
    pub fn begin_rtp_window(&mut self) {
        self.rtp = RtpSummary::default();
        self.rtp_seen_now.clear();
    }

    pub fn on_rtp(&mut self, w: &RtpWindow) {
        self.rtp_seen_now.insert(w.ssrc);
        let limit = self.limits.for_essence(w.essence);
        let skew_limit = self.thresholds.st2022_7_buffer_ns - self.thresholds.st2022_7_guard_ns;
        self.rtp.lost = self.rtp.lost.saturating_add(w.lost);
        self.rtp.pdv_ns = self.rtp.pdv_ns.max(w.pdv_ns);
        self.rtp.leg_skew_ns = self.rtp.leg_skew_ns.max(w.leg_skew_ns);
        self.rtp.degraded |= w.lost > limit.max_lost
            || w.reorder > MAX_REORDER
            || w.pdv_ns.is_some_and(|p| p > limit.max_pdv_ns)
            || w.leg_skew_ns.is_some_and(|s| s > skew_limit);
    }

    /// Önceki pencerede akan bir akış tamamen kesildiyse bu da arızadır.
    pub fn end_rtp_window(&mut self) {
        if !self.rtp_streams.is_subset(&self.rtp_seen_now) {
            self.rtp.degraded = true;
        }
        std::mem::swap(&mut self.rtp_streams, &mut self.rtp_seen_now);
    }

    pub fn tick(
        &mut self,
        tier0: Option<&Ptp4lSnapshot>,
        tier2: Option<&Ptp4lSnapshot>,
        now: Instant,
    ) -> Report {
        let spread = std::mem::take(&mut self.sync_spread);
        let sync_pdv_ns =
            (spread.n >= MIN_SYNC_PDV_SAMPLES).then(|| (spread.max - spread.min) as u64);
        let pdv = self.rtp.pdv_ns.or(sync_pdv_ns);
        let (out, inputs) = self.engine.tick(TickInput {
            tier0,
            tier2,
            hw_t2_offset_ns: self.tier1_offset_ns.take(),
            pdv_ns: pdv.map(|p| p as f64),
            rtp_degraded: self.rtp.degraded,
            now,
        });
        let mut transition = self.machine.step(&inputs, now);
        if let Some(t) = transition.as_mut().filter(|_| self.rtp.degraded) {
            t.evidence.push(format!(
                "RTP: lost={} pdv_ns={:?} skew_ns={:?}",
                self.rtp.lost, self.rtp.pdv_ns, self.rtp.leg_skew_ns
            ));
        }
        Report {
            out,
            inputs,
            transition,
            rtp: self.rtp,
            sync_pdv_ns,
        }
    }

    pub fn health_event(&self, node_id: &str, report: &Report, ts_unix_ms: u64) -> HealthEvent {
        let i = &report.inputs;
        HealthEvent {
            node_id: node_id.to_owned(),
            iface: self.iface.clone(),
            leg: self.leg,
            ts_unix_ms,
            state: self.machine.state(),
            health: report.out.health,
            confidence: report.out.confidence,
            offset_ns: report.out.offset_ns,
            gm_identity: self.engine.gm().current().map(|g| g.identity),
            signals: Signals {
                rtp_degraded: i.rtp_path_degraded,
                path_delay_anomaly: i.path_delay_anomaly,
                gm_identity_changed: i.gm_identity_changed,
                servo_holdover: i.servo_holdover,
                servo_unlocked: i.servo_unlocked,
                ptp_timeout: i.ptp_timeout,
                pdv_trend_up: i.pdv_trend_up,
            },
            evidence: report
                .transition
                .as_ref()
                .map(|t| t.evidence.clone())
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::GC_ESS_AUDIO;
    use crate::state::HealthState;
    use std::time::Duration;

    fn pipeline() -> LegPipeline {
        LegPipeline::new(
            "eth0",
            Leg::A,
            Thresholds::default(),
            EssenceLimits::default(),
        )
    }

    fn window(lost: u32) -> RtpWindow {
        RtpWindow {
            ssrc: 1,
            leg: 1,
            essence: GC_ESS_AUDIO,
            recv: 1000,
            lost,
            reorder: 0,
            dup: 0,
            pdv_ns: Some(1_000),
            leg_skew_ns: None,
        }
    }

    fn drain(p: &mut LegPipeline, w: Option<RtpWindow>) {
        p.begin_rtp_window();
        if let Some(w) = w {
            p.on_rtp(&w);
        }
        p.end_rtp_window();
    }

    #[test]
    fn rtp_loss_raises_alarm_and_clears_after_clean_hold() {
        let mut p = pipeline();
        let t0 = Instant::now();
        drain(&mut p, Some(window(5)));
        for i in 0..10 {
            p.tick(None, None, t0 + Duration::from_millis(500 * i));
        }
        assert_eq!(p.state(), HealthState::Degraded);

        drain(&mut p, Some(window(0)));
        for s in 10..50 {
            p.tick(None, None, t0 + Duration::from_secs(s));
        }
        assert_eq!(p.state(), HealthState::Healthy);
    }

    #[test]
    fn vanished_stream_is_degraded() {
        let mut p = pipeline();
        drain(&mut p, Some(window(0)));
        drain(&mut p, None);
        let r = p.tick(None, None, Instant::now());
        assert!(r.inputs.rtp_path_degraded);
    }

    #[test]
    fn no_measurement_means_no_confidence() {
        let mut p = pipeline();
        let r = p.tick(None, None, Instant::now());
        assert_eq!(r.out.confidence, 0.0);
        assert_eq!(p.state(), HealthState::Healthy);
    }
}
