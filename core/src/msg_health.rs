//! PTP mesaj sağlığı: sequenceId boşlukları + Sync/Announce kesilmesi (mimari §6.1 `msg`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::abi::{GcPtpEvent, PortIdentity, GC_PTP_ANNOUNCE, GC_PTP_SYNC};

/// ST 2059-2 varsayılanlarında Sync 8 Hz, Announce 4 Hz; bu sınırlar cömert.
const SYNC_TIMEOUT: Duration = Duration::from_secs(3);
const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(6);
/// Bundan büyük sıçrama kayıp değil, kaynağın yeniden başlamasıdır.
const RESYNC_GAP: u16 = 1000;
const MAX_STREAMS: usize = 1024;

#[derive(Debug, Default)]
pub struct MsgHealth {
    last_seq: HashMap<(PortIdentity, u8, u8), u16>,
    last_sync: Option<Instant>,
    last_announce: Option<Instant>,
    gaps_total: u64,
    gaps_window: u32,
}

impl MsgHealth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Yalnız Sync ve Announce izlenir: diğer mesaj tiplerinin sequenceId'si
    /// istekte bulunan uca aittir, kaynak başına ardışık değildir.
    pub fn observe(&mut self, ev: &GcPtpEvent, now: Instant) {
        match ev.msg_type {
            GC_PTP_SYNC => self.last_sync = Some(now),
            GC_PTP_ANNOUNCE => self.last_announce = Some(now),
            _ => return,
        }
        if self.last_seq.len() >= MAX_STREAMS {
            self.last_seq.clear();
        }
        let key = (PortIdentity::from_ptp(ev), ev.domain, ev.msg_type);
        if let Some(prev) = self.last_seq.insert(key, ev.sequence_id) {
            let missing = ev.sequence_id.wrapping_sub(prev).wrapping_sub(1);
            if missing > 0 && missing < RESYNC_GAP {
                self.gaps_total += u64::from(missing);
                self.gaps_window = self.gaps_window.saturating_add(u32::from(missing));
            }
        }
    }

    pub fn gaps_total(&self) -> u64 {
        self.gaps_total
    }

    /// Daha önce görülen bir mesaj akışı kesildi mi?
    pub fn timed_out(&self, now: Instant) -> bool {
        let silent = |at: Option<Instant>, limit| {
            at.is_some_and(|t| now.saturating_duration_since(t) > limit)
        };
        silent(self.last_sync, SYNC_TIMEOUT) || silent(self.last_announce, ANNOUNCE_TIMEOUT)
    }

    /// 0..1 skor üretir ve pencere sayacını sıfırlar.
    pub fn take_score(&mut self, now: Instant) -> f64 {
        let gaps = std::mem::take(&mut self.gaps_window);
        if self.timed_out(now) {
            0.0
        } else {
            (1.0 - f64::from(gaps) * 0.2).max(0.2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::ptp_event;

    #[test]
    fn counts_missing_sequence_ids_across_wraparound() {
        let mut m = MsgHealth::new();
        let now = Instant::now();
        m.observe(&ptp_event(GC_PTP_SYNC, u16::MAX), now);
        m.observe(&ptp_event(GC_PTP_SYNC, 2), now);
        assert_eq!(m.gaps_total(), 2);
        assert!(m.take_score(now) < 1.0);
        assert_eq!(m.take_score(now), 1.0);
    }

    #[test]
    fn source_restart_is_not_counted_as_loss() {
        let mut m = MsgHealth::new();
        let now = Instant::now();
        m.observe(&ptp_event(GC_PTP_SYNC, 5000), now);
        m.observe(&ptp_event(GC_PTP_SYNC, 0), now);
        assert_eq!(m.gaps_total(), 0);
    }

    #[test]
    fn silence_after_traffic_scores_zero() {
        let mut m = MsgHealth::new();
        let now = Instant::now();
        assert_eq!(m.take_score(now + Duration::from_secs(60)), 1.0);
        m.observe(&ptp_event(GC_PTP_SYNC, 1), now);
        assert_eq!(m.take_score(now + Duration::from_secs(4)), 0.0);
    }
}
