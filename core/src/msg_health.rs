//! PTP mesaj sağlığı: sequenceId boşlukları + Sync/Announce kesilmesi (mimari §6.1 `msg`)
//! ve unicast pazarlığı sayaçları (Signaling).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::abi::{
    GcPtpEvent, PortIdentity, GC_PTP_ANNOUNCE, GC_PTP_SIGNALING, GC_PTP_SYNC, PTP_FLAG_UNICAST,
    SIG_TLV_CANCEL, SIG_TLV_GRANT, SIG_TLV_REQUEST,
};

/// ST 2059-2 varsayılanlarında Sync 8 Hz, Announce 4 Hz; bu sınırlar cömert.
const SYNC_TIMEOUT: Duration = Duration::from_secs(3);
const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(6);
/// Bundan büyük sıçrama kayıp değil, kaynağın yeniden başlamasıdır.
const RESYNC_GAP: u16 = 1000;
const MAX_STREAMS: usize = 1024;
/// Pencerede en az bir unicast reddi varsa skorun üst sınırı.
const DENIAL_SCORE_CAP: f64 = 0.5;

/// Unicast pazarlığının kümülatif sayaçları. `denials`: süresi 0 olan GRANT.
/// Signaling'de yalnız ilk TLV sayılır (BPF yalnız onu ayrıştırır).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnicastCounters {
    pub unicast_msgs: u64,
    pub requests: u64,
    pub grants: u64,
    pub denials: u64,
    pub cancels: u64,
}

#[derive(Debug, Default)]
pub struct MsgHealth {
    last_seq: HashMap<(PortIdentity, u8, u8), u16>,
    last_sync: Option<Instant>,
    last_announce: Option<Instant>,
    gaps_total: u64,
    gaps_window: u32,
    unicast: UnicastCounters,
    denials_window: u32,
}

impl MsgHealth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Unicast sayaçları her mesajda güncellenir. Sıra/kesinti takibi ise yalnız
    /// Sync ve Announce içindir: diğer mesaj tiplerinin sequenceId'si istekte
    /// bulunan uca aittir, kaynak başına ardışık değildir.
    pub fn observe(&mut self, ev: &GcPtpEvent, now: Instant) {
        self.observe_unicast(ev);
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

    fn observe_unicast(&mut self, ev: &GcPtpEvent) {
        let c = &mut self.unicast;
        if ev.flag_field & PTP_FLAG_UNICAST != 0 {
            c.unicast_msgs += 1;
        }
        if ev.msg_type != GC_PTP_SIGNALING {
            return;
        }
        match ev.sig_tlv_type {
            SIG_TLV_REQUEST => c.requests += 1,
            SIG_TLV_GRANT if ev.sig_duration_s > 0 => c.grants += 1,
            SIG_TLV_GRANT => {
                c.denials += 1;
                self.denials_window = self.denials_window.saturating_add(1);
            }
            SIG_TLV_CANCEL => c.cancels += 1,
            _ => {}
        }
    }

    pub fn unicast(&self) -> UnicastCounters {
        self.unicast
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
        let denials = std::mem::take(&mut self.denials_window);
        if self.timed_out(now) {
            return 0.0;
        }
        let score = (1.0 - f64::from(gaps) * 0.2).max(0.2);
        if denials > 0 {
            score.min(DENIAL_SCORE_CAP)
        } else {
            score
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{
        GC_PTP_DELAY_RESP, SIG_TLV_ACK_CANCEL, SIG_TLV_CANCEL, SIG_TLV_GRANT, SIG_TLV_REQUEST,
    };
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

    // Kaynak: `scripts/dev-capture-unicast.sh` — gerçek ptp4l 4.0 unicast
    // pazarlığı (UDP yükü, PTP başlığından itibaren). İkisinde de ilk TLV
    // bayt 44'te; bayt 48 üst nibble = istenen mesaj tipi (0xB, Announce),
    // bayt 49 = logInterMessagePeriod (1), bayt 50..54 = süre (3600 s).
    // REQUEST_UNICAST_TRANSMISSION (tlvType 0x0004, lengthField 6):
    //   0c1200360000040000000000000000000000000082335efffe9828bc00010000
    //   007fffffffffffffffffffff00040006b00100000e10
    // GRANT_UNICAST_TRANSMISSION (tlvType 0x0005, lengthField 8, renewal=1):
    //   0c120038000004000000000000000000000000002a5b51fffef92de800010000
    //   007f82335efffe9828bc000100050008b00100000e100001
    fn signaling(tlv_type: u16, duration_s: u32) -> GcPtpEvent {
        GcPtpEvent {
            flag_field: PTP_FLAG_UNICAST,
            sig_msg_type: GC_PTP_ANNOUNCE,
            sig_tlv_type: tlv_type,
            sig_duration_s: duration_s,
            sig_log_period: 1,
            ..ptp_event(GC_PTP_SIGNALING, 0)
        }
    }

    #[test]
    fn counts_unicast_negotiation_outcomes() {
        let mut m = MsgHealth::new();
        let now = Instant::now();
        m.observe(&signaling(SIG_TLV_REQUEST, 3600), now);
        m.observe(&signaling(SIG_TLV_GRANT, 3600), now);
        m.observe(&signaling(SIG_TLV_GRANT, 0), now);
        m.observe(&signaling(SIG_TLV_CANCEL, 0), now);
        m.observe(&signaling(SIG_TLV_ACK_CANCEL, 0), now);
        let expected = UnicastCounters {
            unicast_msgs: 5,
            requests: 1,
            grants: 1,
            denials: 1,
            cancels: 1,
        };
        assert_eq!(m.unicast(), expected);
    }

    #[test]
    fn counts_unicast_flag_on_non_signaling_messages() {
        let mut m = MsgHealth::new();
        let now = Instant::now();
        let mut ev = ptp_event(GC_PTP_SYNC, 1);
        ev.flag_field = PTP_FLAG_UNICAST;
        m.observe(&ev, now);
        ev.msg_type = GC_PTP_DELAY_RESP;
        m.observe(&ev, now);
        m.observe(&ptp_event(GC_PTP_SYNC, 2), now);
        assert_eq!(m.unicast().unicast_msgs, 2);
    }

    #[test]
    fn denial_lowers_one_score_then_recovers() {
        let mut m = MsgHealth::new();
        let now = Instant::now();
        m.observe(&signaling(SIG_TLV_GRANT, 0), now);
        assert_eq!(m.take_score(now), 0.5);
        assert_eq!(m.take_score(now), 1.0);
    }

    #[test]
    fn signaling_without_tlv_is_ignored() {
        let mut m = MsgHealth::new();
        let now = Instant::now();
        let mut ev = signaling(0, 0);
        ev.flag_field = 0;
        m.observe(&ev, now);
        assert_eq!(m.unicast(), UnicastCounters::default());
        assert_eq!(m.take_score(now), 1.0);
    }
}
