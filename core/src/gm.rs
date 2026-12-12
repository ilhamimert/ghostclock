//! Grandmaster izleme: kimlik/öncelik DEĞİŞİMİ (mimari §6.3, §8).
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
}

#[derive(Debug, Default)]
pub struct GmTracker {
    current: Option<GmInfo>,
    identity_changed_at: Option<Instant>,
    priority_changed_at: Option<Instant>,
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
            } else if (prev.priority1, prev.priority2) != (info.priority1, info.priority2) {
                self.priority_changed_at = Some(now);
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
}
