//! Durum makinesi: NORMAL → SUSPECT → DEGRADED → CRITICAL (mimari §8).
//!
//! Kurallar:
//!   - Tek metrik ASLA CRITICAL tetiklemez — çoklu-metrik AND + güven eşiği.
//!   - Histerezis: min-hold-time, ardışık-örnek sayacı, failback gecikmesi.
//!   - Her geçiş kanıtla loglanır (`Transition.evidence`).
//!
//! Saf mantık; I/O yok. `Inputs` L1 füzyonundan (fuse.rs) gelir.

use std::time::{Duration, Instant};

use crate::config::Thresholds;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum HealthState {
    Healthy = 0,
    Suspect = 1,
    Degraded = 2,
    Critical = 3,
}

impl HealthState {
    pub fn as_str(self) -> &'static str {
        match self {
            HealthState::Healthy => "HEALTHY",
            HealthState::Suspect => "SUSPECT",
            HealthState::Degraded => "DEGRADED",
            HealthState::Critical => "CRITICAL",
        }
    }
}

/// Füzyon motorundan gelen anlık girdi.
#[derive(Debug, Clone, Copy)]
pub struct Inputs {
    pub abs_offset_ns: i64,
    pub anomaly_score: f64, // 0..1
    pub pdv_trend_up: bool,
    pub servo_holdover: bool,
    pub servo_unlocked: bool,
    pub path_delay_anomaly: bool,
    pub gm_identity_changed: bool,
    pub gm_priority_changed: bool,
    /// GM `timeTraceable` kaybı / variance artışı: yalnız SUSPECT sebebi.
    pub gm_quality_degraded: bool,
    pub rtp_path_degraded: bool,
    /// Daha önce akan Sync/Announce kesildi.
    pub ptp_timeout: bool,
    pub tier_disagreement_ns: i64,
    pub confidence: f64, // 0..1 — ölçüm güveni
}

#[derive(Debug, Clone)]
pub struct Transition {
    pub from: HealthState,
    pub to: HealthState,
    pub evidence: Vec<String>,
}

pub struct StateMachine {
    th: Thresholds,
    state: HealthState,
    suspect_hits: u32,
    clean_since: Option<Instant>,
    entered_bad_at: Option<Instant>,
    min_confidence_for_critical: f64,
}

impl StateMachine {
    pub fn new(th: Thresholds) -> Self {
        Self {
            th,
            state: HealthState::Healthy,
            suspect_hits: 0,
            clean_since: None,
            entered_bad_at: None,
            min_confidence_for_critical: 0.8,
        }
    }

    pub fn state(&self) -> HealthState {
        self.state
    }

    /// Yeniden kalibrasyon: offset eşiklerini çalışırken değiştirir.
    pub fn set_offset_thresholds(&mut self, suspect: i64, degraded: i64, critical: i64) {
        self.th.suspect_offset_ns = suspect;
        self.th.degraded_offset_ns = degraded;
        self.th.critical_offset_ns = critical;
    }

    /// Ölçüm güvenilmezse durum makinesi DONAR (mimari §11.4 FMEA).
    pub fn measurement_trusted(&self, i: &Inputs) -> bool {
        i.tier_disagreement_ns.abs() <= self.th.tier_disagree_ns
    }

    pub fn step(&mut self, i: &Inputs, now: Instant) -> Option<Transition> {
        if !self.measurement_trusted(i) {
            // güvenilmez ölçüm: mevcut durumu koru, sayaçları dondurma dışında dokunma
            return None;
        }

        let prev = self.state;
        let mut ev: Vec<String> = Vec::new();

        // --- yükseliş koşulları ---
        // Offset normalken de paket yolu / GM arızası görünür olmalı (§6.3).
        let path_fault = i.rtp_path_degraded || i.ptp_timeout || i.servo_holdover;
        // GM kalite düşüşü öngörücü sinyaldir: `path_fault` DEĞİL, tek başına
        // DEGRADED üretemez.
        let suspect_cond = path_fault
            || i.gm_quality_degraded
            || i.anomaly_score > 0.7
            || i.abs_offset_ns > self.th.suspect_offset_ns;

        if suspect_cond {
            self.suspect_hits = self.suspect_hits.saturating_add(1);
            if self.entered_bad_at.is_none() {
                self.entered_bad_at = Some(now);
            }
        } else {
            self.suspect_hits = self.suspect_hits.saturating_sub(1);
            if self.suspect_hits == 0 {
                self.entered_bad_at = None;
            }
        }

        let degraded_cond = (i.abs_offset_ns > self.th.degraded_offset_ns
            || i.pdv_trend_up
            || path_fault)
            && self
                .entered_bad_at
                .map(|t| now.duration_since(t) >= Duration::from_millis(self.th.degraded_hold_ms))
                .unwrap_or(false);

        let critical_corroboration = i.servo_unlocked
            || i.path_delay_anomaly
            || i.gm_identity_changed
            || i.gm_priority_changed
            || i.rtp_path_degraded;

        let critical_cond = i.abs_offset_ns > self.th.critical_offset_ns
            && critical_corroboration
            && i.confidence >= self.min_confidence_for_critical;

        // --- hedef durumu belirle ---
        let target = if critical_cond {
            ev.push(format!(
                "offset {} ns > {} ns; corroboration={}; conf={:.2}",
                i.abs_offset_ns, self.th.critical_offset_ns, critical_corroboration, i.confidence
            ));
            HealthState::Critical
        } else if degraded_cond {
            ev.push(format!(
                "offset {} ns / pdv_up={} / holdover={} / rtp={} / timeout={} — {} ms sürekli",
                i.abs_offset_ns,
                i.pdv_trend_up,
                i.servo_holdover,
                i.rtp_path_degraded,
                i.ptp_timeout,
                self.th.degraded_hold_ms
            ));
            HealthState::Degraded
        } else if suspect_cond && self.suspect_hits >= self.th.suspect_consecutive {
            ev.push(format!(
                "anomaly={:.2} / offset {} ns / gm_kalite_düşüşü={} — {} ardışık",
                i.anomaly_score, i.abs_offset_ns, i.gm_quality_degraded, self.suspect_hits
            ));
            HealthState::Suspect
        } else {
            HealthState::Healthy
        };

        // --- düşüş histerezisi ---
        // `clean_since`: hedefin mevcut durumdan KESİNTİSİZ daha düşük olduğu
        // sürenin başlangıcı. Nüks (hedef >= mevcut) sayacı sıfırlar.
        let in_alarm = prev >= HealthState::Degraded;
        let next = if in_alarm && target < prev {
            let since = *self.clean_since.get_or_insert(now);
            if now.duration_since(since) >= Duration::from_millis(self.th.failback_hold_ms) {
                ev.push(format!("failback: {} ms temiz", self.th.failback_hold_ms));
                self.clean_since = None;
                target
            } else {
                prev
            }
        } else {
            self.clean_since = None;
            target
        };

        if next == prev {
            return None;
        }
        self.state = next;
        Some(Transition {
            from: prev,
            to: next,
            evidence: ev,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Inputs {
        Inputs {
            abs_offset_ns: 0,
            anomaly_score: 0.0,
            pdv_trend_up: false,
            servo_holdover: false,
            servo_unlocked: false,
            path_delay_anomaly: false,
            gm_identity_changed: false,
            gm_priority_changed: false,
            rtp_path_degraded: false,
            ptp_timeout: false,
            gm_quality_degraded: false,
            tier_disagreement_ns: 0,
            confidence: 1.0,
        }
    }

    #[test]
    fn single_spike_does_not_reach_critical() {
        let mut sm = StateMachine::new(Thresholds::default());
        let mut i = base();
        i.abs_offset_ns = 5_000; // tek büyük offset ama corroboration yok
        let t0 = Instant::now();
        sm.step(&i, t0);
        // corroboration olmadan CRITICAL imkânsız
        assert!(sm.state() < HealthState::Critical);
    }

    #[test]
    fn untrusted_measurement_freezes() {
        let mut sm = StateMachine::new(Thresholds::default());
        let mut i = base();
        i.tier_disagreement_ns = 10_000;
        i.abs_offset_ns = 9_999;
        assert!(sm.step(&i, Instant::now()).is_none());
        assert_eq!(sm.state(), HealthState::Healthy);
    }

    #[test]
    fn degraded_recovers_after_failback_hold() {
        let th = Thresholds::default();
        let hold = Duration::from_millis(th.failback_hold_ms);
        let mut sm = StateMachine::new(th);
        let mut bad = base();
        bad.abs_offset_ns = 1_500;
        let t0 = Instant::now();
        sm.step(&bad, t0);
        sm.step(&bad, t0 + Duration::from_millis(200));
        assert_eq!(sm.state(), HealthState::Degraded);

        let clean = base();
        let t1 = t0 + Duration::from_secs(1);
        for s in 0..=hold.as_secs() + 1 {
            sm.step(&clean, t1 + Duration::from_secs(s));
        }
        assert_eq!(sm.state(), HealthState::Healthy);
    }

    #[test]
    fn relapse_restarts_failback_timer() {
        let mut sm = StateMachine::new(Thresholds::default());
        let mut bad = base();
        bad.abs_offset_ns = 1_500;
        let t0 = Instant::now();
        sm.step(&bad, t0);
        sm.step(&bad, t0 + Duration::from_millis(200));
        sm.step(&base(), t0 + Duration::from_secs(1));
        sm.step(&bad, t0 + Duration::from_secs(20));
        sm.step(&base(), t0 + Duration::from_secs(21));
        sm.step(&base(), t0 + Duration::from_secs(40));
        assert_eq!(sm.state(), HealthState::Degraded);
    }

    #[test]
    fn gm_quality_alone_reaches_suspect_never_degraded() {
        let mut sm = StateMachine::new(Thresholds::default());
        let mut i = base();
        i.gm_quality_degraded = true;
        let t0 = Instant::now();
        let mut worst = HealthState::Healthy;
        for n in 0..200 {
            sm.step(&i, t0 + Duration::from_millis(500 * n));
            worst = worst.max(sm.state());
        }
        assert_eq!(worst, HealthState::Suspect);
    }

    #[test]
    fn offset_thresholds_can_be_replaced_at_runtime() {
        let mut i = base();
        i.abs_offset_ns = 1_500;
        let t0 = Instant::now();
        let mut sm = StateMachine::new(Thresholds::default());
        sm.set_offset_thresholds(2_000, 4_000, 8_000);
        sm.step(&i, t0);
        sm.step(&i, t0 + Duration::from_millis(200));
        assert_eq!(sm.state(), HealthState::Healthy);
        sm.set_offset_thresholds(500, 1_000, 2_000);
        sm.step(&i, t0 + Duration::from_millis(400));
        sm.step(&i, t0 + Duration::from_millis(600));
        assert_eq!(sm.state(), HealthState::Degraded);
    }
}
