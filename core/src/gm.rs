//! Grandmaster izleme: kimlik/öncelik DEĞİŞİMİ ve kalite düşüşü (mimari §6.3, §8).
//!
//! "Değişti" bilgisi tek bir örnekte kaybolmasın diye `HOLD` süresince açık kalır.

use std::time::{Duration, Instant};

const HOLD: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GmInfo {
    pub identity: u64,
    pub clock_class: u8,
    pub priority1: u8,
    pub priority2: u8,
    /// Announce `timeTraceable` bayrağı; PARENT dataset'i bunu taşımaz (`None`).
    pub time_traceable: Option<bool>,
    /// offsetScaledLogVariance — büyüdükçe saat kararsızlaşır.
    pub variance: Option<u16>,
}

#[derive(Debug, Default)]
pub struct GmTracker {
    current: Option<GmInfo>,
    identity_changed_at: Option<Instant>,
    priority_changed_at: Option<Instant>,
    quality_degraded_at: Option<Instant>,
    identity_changes: u64,
}

impl GmTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, info: GmInfo, now: Instant) {
        if let Some(prev) = self.current {
            if prev.identity != info.identity {
                self.identity_changed_at = Some(now);
                self.identity_changes += 1;
            } else {
                if (prev.priority1, prev.priority2) != (info.priority1, info.priority2) {
                    self.priority_changed_at = Some(now);
                }
                if quality_dropped(&prev, &info) {
                    self.quality_degraded_at = Some(now);
                }
            }
        }
        self.current = Some(info);
    }

    pub fn current(&self) -> Option<GmInfo> {
        self.current
    }

    pub fn identity_changes(&self) -> u64 {
        self.identity_changes
    }

    pub fn identity_changed(&self, now: Instant) -> bool {
        within_hold(self.identity_changed_at, now)
    }

    pub fn priority_changed(&self, now: Instant) -> bool {
        within_hold(self.priority_changed_at, now)
    }

    /// Aynı GM'de `timeTraceable` kaybı veya variance artışı — holdover'ın
    /// clockClass'tan önce görülen habercisi (mimari §6.3).
    pub fn quality_degraded(&self, now: Instant) -> bool {
        within_hold(self.quality_degraded_at, now)
    }
}

fn quality_dropped(prev: &GmInfo, next: &GmInfo) -> bool {
    let lost_traceability = prev.time_traceable == Some(true) && next.time_traceable == Some(false);
    let variance_rose = matches!((prev.variance, next.variance), (Some(a), Some(b)) if b > a);
    lost_traceability || variance_rose
}

fn within_hold(at: Option<Instant>, now: Instant) -> bool {
    at.is_some_and(|t| now.saturating_duration_since(t) < HOLD)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gm(identity: u64, priority1: u8) -> GmInfo {
        GmInfo {
            identity,
            clock_class: 6,
            priority1,
            priority2: 128,
            time_traceable: None,
            variance: None,
        }
    }

    #[test]
    fn first_announce_is_not_a_change() {
        let mut t = GmTracker::new();
        let now = Instant::now();
        t.observe(gm(1, 128), now);
        assert!(!t.identity_changed(now));
    }

    #[test]
    fn identity_change_is_held_then_expires() {
        let mut t = GmTracker::new();
        let now = Instant::now();
        t.observe(gm(1, 128), now);
        t.observe(gm(2, 128), now);
        assert!(t.identity_changed(now + Duration::from_secs(30)));
        assert!(!t.identity_changed(now + HOLD));
        assert_eq!(t.identity_changes(), 1);
    }

    #[test]
    fn priority_change_is_reported_separately() {
        let mut t = GmTracker::new();
        let now = Instant::now();
        t.observe(gm(1, 128), now);
        t.observe(gm(1, 100), now);
        assert!(t.priority_changed(now));
        assert!(!t.identity_changed(now));
    }

    fn quality(identity: u64, traceable: Option<bool>, variance: Option<u16>) -> GmInfo {
        GmInfo {
            time_traceable: traceable,
            variance,
            ..gm(identity, 128)
        }
    }

    fn degraded_after(prev: GmInfo, next: GmInfo) -> bool {
        let mut t = GmTracker::new();
        let now = Instant::now();
        t.observe(prev, now);
        t.observe(next, now);
        t.quality_degraded(now)
    }

    #[test]
    fn variance_rise_flags_quality_but_a_fall_does_not() {
        let low = quality(1, Some(true), Some(100));
        let high = quality(1, Some(true), Some(200));
        assert!(degraded_after(low, high));
        assert!(!degraded_after(high, low));
        assert!(!degraded_after(low, low));
    }

    #[test]
    fn traceability_loss_flags_quality() {
        let traceable = quality(1, Some(true), Some(100));
        let lost = quality(1, Some(false), Some(100));
        assert!(degraded_after(traceable, lost));
        assert!(!degraded_after(lost, traceable));
        assert!(!degraded_after(quality(1, None, Some(100)), lost));
    }

    #[test]
    fn identity_change_is_not_a_quality_degradation() {
        let a = quality(1, Some(true), Some(100));
        let b = quality(2, Some(false), Some(900));
        assert!(!degraded_after(a, b));
    }

    #[test]
    fn quality_flag_expires_after_hold() {
        let mut t = GmTracker::new();
        let now = Instant::now();
        t.observe(quality(1, Some(true), Some(1)), now);
        t.observe(quality(1, Some(true), Some(2)), now);
        assert!(t.quality_degraded(now + Duration::from_secs(59)));
        assert!(!t.quality_degraded(now + HOLD));
    }
}
