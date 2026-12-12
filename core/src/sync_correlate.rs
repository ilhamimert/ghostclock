//! Sync ↔ Follow_Up eşleştirmesi (two-step PTP) — mimari §16.
//!
//! **Neden gerekli:** two-step modda Sync mesajının `originTimestamp` alanı
//! anlamsızdır (gerçek `ptp4l` trafiğinde gözlemlenen değer: tamamen sıfır,
//! placeholder). Gerçek zaman damgası `Follow_Up`'ın `preciseOriginTimestamp`
//! alanında gelir ve `sequenceId` + kaynak port ile Sync'e eşleştirilir.
//! One-step modda Sync'in kendi alanı zaten geçerlidir, eşleştirme gerekmez.
//!
//! Bu gerçek `ptp4l` (linuxptp 4.0, software timestamping — ki bu her zaman
//! two-step gerektirir) trafiğinden `tcpdump` ile yakalanıp doğrulanmıştır:
//! Sync flagField=0x0200 (twoStepFlag), originTimestamp=0; eşleşen Follow_Up
//! (aynı sequenceId=0, aynı clockIdentity/port) preciseOriginTimestamp'te
//! gerçek, makul bir Unix zaman damgası taşıyor. Aşağıdaki test bu ham
//! olayları fixture olarak kullanır.

#![allow(dead_code)]

use std::collections::HashMap;

use crate::abi::{GcPtpEvent, GC_PTP_FOLLOW_UP, GC_PTP_SYNC};

type Key = (u8, [u8; 8], u16, u16); // (domain, clockIdentity, portNumber, sequenceId)

const MAX_PENDING: usize = 4096; // bkz hwts.rs'teki aynı desen: taşarsa temizle

/// correctionField (64-bit işaretli fixed-point, ns × 2^16) -> tam ns.
pub fn correction_ns(raw: u64) -> i64 {
    (raw as i64) >> 16
}

fn key_of(ev: &GcPtpEvent) -> Key {
    (
        ev.domain,
        ev.src_clock_id,
        ev.src_port_number,
        ev.sequence_id,
    )
}

/// Bekleyen two-step Sync'lerin correctionField'ini tutar; eşleşen Follow_Up
/// gelince gerçek t1'i (ns, PHC/TAI zaman tabanında) hesaplar.
#[derive(Default)]
pub struct SyncCorrelator {
    pending: HashMap<Key, (i64, u64)>, // key -> (Sync correctionField ns, Sync varışı)
    resolved_arrival_ns: Option<u64>,
}

impl SyncCorrelator {
    pub fn new() -> Self {
        Self::default()
    }

    /// En son çözülen Sync'in varış anı.
    pub fn resolved_arrival_ns(&self) -> Option<u64> {
        self.resolved_arrival_ns
    }

    /// Bir PTP olayını işle. Gerçek t1 çözüldüyse (`Some`) döner — one-step
    /// Sync'te hemen, two-step'te eşleşen Follow_Up gelince.
    pub fn ingest(&mut self, ev: &GcPtpEvent) -> Option<i64> {
        match ev.msg_type {
            GC_PTP_SYNC if ev.two_step != 0 => {
                if self.pending.len() >= MAX_PENDING {
                    self.pending.clear();
                }
                self.pending.insert(
                    key_of(ev),
                    (correction_ns(ev.correction_field), ev.t_tai_ns),
                );
                None
            }
            GC_PTP_SYNC => {
                // one-step: Sync'in kendi originTimestamp'i zaten geçerli t1
                self.resolved_arrival_ns = Some(ev.t_tai_ns);
                Some(ev.origin_ts_ns as i64 + correction_ns(ev.correction_field))
            }
            GC_PTP_FOLLOW_UP => {
                let (sync_corr, arrival) = self.pending.remove(&key_of(ev))?;
                self.resolved_arrival_ns = Some(arrival);
                Some(ev.origin_ts_ns as i64 + sync_corr + correction_ns(ev.correction_field))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::GC_PTP_ANNOUNCE;

    /// `scripts/_capture_sync_fup.sh` ile gerçek `ptp4l -S` (software
    /// timestamping, dolayısıyla zorunlu two-step) trafiğinden `tcpdump -xx`
    /// ile yakalanan gerçek Sync + eşleşen Follow_Up olayları.
    fn real_sync() -> GcPtpEvent {
        GcPtpEvent {
            t_tai_ns: 0,
            correction_field: 0,
            origin_ts_ns: 0, // gerçek trafikte gözlemlenen: tamamen sıfır placeholder
            gm_identity: 0,
            src_clock_id: [0x62, 0x57, 0x10, 0xff, 0xfe, 0x4e, 0xfb, 0x1a],
            src_port_number: 1,
            sequence_id: 0,
            flag_field: 0x0200, // twoStepFlag (bit9) — gerçek pakette gözlemlendi
            msg_type: GC_PTP_SYNC,
            ptp_version: 0x12,
            domain: 0,
            leg: 0,
            two_step: 1,
            transport: 4,
            gm_clock_class: 0,
            gm_clock_accuracy: 0,
            gm_offset_scaled_log_variance: 0,
            gm_priority1: 0,
            gm_priority2: 0,
            steps_removed: 0,
            time_source: 0,
            sig_msg_type: 0,
            sig_tlv_type: 0,
            sig_duration_s: 0,
            sig_log_period: 0,
            _pad: [0; 3],
        }
    }

    fn real_follow_up() -> GcPtpEvent {
        // preciseOriginTimestamp = sec 0x00006aa3cd55, nsec 0x073d7171
        //   -> gerçek ns = 1_789_673_301 * 1_000_000_000 + 121_275_761
        let mut ev = real_sync();
        ev.msg_type = GC_PTP_FOLLOW_UP;
        ev.two_step = 0;
        ev.flag_field = 0;
        ev.origin_ts_ns = 1_789_673_301_121_275_761;
        ev
    }

    #[test]
    fn two_step_sync_alone_resolves_nothing() {
        let mut c = SyncCorrelator::new();
        assert_eq!(c.ingest(&real_sync()), None);
    }

    #[test]
    fn matching_follow_up_resolves_real_t1_not_syncs_zero() {
        let mut c = SyncCorrelator::new();
        assert_eq!(c.ingest(&real_sync()), None);
        let t1 = c.ingest(&real_follow_up());
        // Sync'in kendi (anlamsız, sıfır) alanı DEĞİL, Follow_Up'ın gerçek
        // preciseOriginTimestamp'i dönmeli.
        assert_eq!(t1, Some(1_789_673_301_121_275_761));
    }

    #[test]
    fn correction_field_from_both_messages_is_summed() {
        let mut c = SyncCorrelator::new();
        let mut sync = real_sync();
        sync.correction_field = (300i64 << 16) as u64; // +300 ns (TC residency)
        assert_eq!(c.ingest(&sync), None);

        let mut fup = real_follow_up();
        fup.correction_field = (50i64 << 16) as u64; // +50 ns ek
        let t1 = c.ingest(&fup).unwrap();
        assert_eq!(t1, 1_789_673_301_121_275_761 + 300 + 50);
    }

    #[test]
    fn follow_up_without_matching_sync_is_ignored() {
        let mut c = SyncCorrelator::new();
        assert_eq!(c.ingest(&real_follow_up()), None); // eşleşen Sync hiç gelmedi
    }

    #[test]
    fn one_step_sync_resolves_immediately_from_its_own_field() {
        let mut c = SyncCorrelator::new();
        let mut sync = real_sync();
        sync.two_step = 0;
        sync.origin_ts_ns = 42_000_000_000;
        assert_eq!(c.ingest(&sync), Some(42_000_000_000));
    }

    #[test]
    fn non_sync_messages_never_resolve() {
        let mut c = SyncCorrelator::new();
        let mut announce = real_sync();
        announce.msg_type = GC_PTP_ANNOUNCE;
        assert_eq!(c.ingest(&announce), None);
    }
}
