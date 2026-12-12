//! RTP essence analizi: pencere farkları, PDV yüzdeliği, ST 2022-7 bacak skew'i
//! (mimari §5.5). eBPF sayaçları KÜMÜLATİFTİR; pencere farkı burada alınır.

use std::collections::HashMap;

use crate::abi::{GcRtpEvent, GC_ESS_AUDIO, GC_IAT_BUCKETS, GC_LEG_A, GC_LEG_B};

const MAX_STREAMS: usize = 4096;
/// Bundan büyük A/B farkı skew değil, iki akışın eşleşmediğini gösterir.
const MAX_PLAUSIBLE_SKEW_NS: i64 = 1_000_000_000;
const MIN_PDV_SAMPLES: u64 = 100;

/// Log-lineer histogram: oktav başına 4 kova, taban 256 ns (bkz `iat_bucket`,
/// `bpf/ptp_probe.bpf.c`). Dönüş: kovanın üst sınırı (ns).
pub fn bucket_upper_ns(i: usize) -> u64 {
    let octave = (i / 4) as u32;
    let sub = (i % 4) as u64;
    let base = 256u64 << octave;
    base + (base / 4) * (sub + 1)
}

/// `q` yüzdeliğinin düştüğü kovanın üst sınırı.
pub fn hist_quantile_ns(hist: &[u32; GC_IAT_BUCKETS], q: f64) -> Option<u64> {
    let total: u64 = hist.iter().map(|&c| u64::from(c)).sum();
    if total == 0 {
        return None;
    }
    let rank = ((total as f64 * q).ceil() as u64).clamp(1, total);
    let mut acc = 0;
    for (i, &c) in hist.iter().enumerate() {
        acc += u64::from(c);
        if acc >= rank {
            return Some(bucket_upper_ns(i));
        }
    }
    None
}

/// PDV tahmini = p99.9(IAT) − p50(IAT).
pub fn pdv_p999_ns(hist: &[u32; GC_IAT_BUCKETS]) -> Option<u64> {
    let total: u64 = hist.iter().map(|&c| u64::from(c)).sum();
    if total < MIN_PDV_SAMPLES {
        return None;
    }
    Some(hist_quantile_ns(hist, 0.999)? - hist_quantile_ns(hist, 0.5)?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpWindow {
    pub ssrc: u32,
    pub leg: u8,
    pub essence: u8,
    pub recv: u32,
    pub lost: u32,
    pub reorder: u32,
    pub dup: u32,
    pub pdv_ns: Option<u64>,
    /// |A − B| varış farkı (RTP zaman damgası farkından arındırılmış).
    pub leg_skew_ns: Option<i64>,
}

#[derive(Debug, Default)]
pub struct RtpTracker {
    last: HashMap<(u32, u8), GcRtpEvent>,
}

impl RtpTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// `cur`: kümülatif sayaçlar; `t_tai_ns` = son paketin varış anı.
    /// Yeni paket yoksa `None`.
    pub fn update(&mut self, cur: &GcRtpEvent) -> Option<RtpWindow> {
        if self.last.len() >= MAX_STREAMS {
            self.last.clear();
        }
        let prev = self.last.insert((cur.ssrc, cur.leg), *cur);
        // recv geriye gittiyse eBPF kaydı yeniden yaratılmıştır: sıfırdan say.
        let base = prev.filter(|p| cur.recv >= p.recv);
        let delta = |now: u32, then: fn(&GcRtpEvent) -> u32| {
            now.saturating_sub(base.as_ref().map(then).unwrap_or(0))
        };
        let recv = delta(cur.recv, |p| p.recv);
        if recv == 0 {
            return None;
        }
        let mut hist = cur.iat_hist;
        if let Some(p) = base.as_ref() {
            for (h, old) in hist.iter_mut().zip(p.iat_hist) {
                *h = h.saturating_sub(old);
            }
        }
        Some(RtpWindow {
            ssrc: cur.ssrc,
            leg: cur.leg,
            essence: cur.essence,
            recv,
            lost: delta(cur.lost, |p| p.lost),
            reorder: delta(cur.reorder, |p| p.reorder),
            dup: delta(cur.dup, |p| p.dup),
            pdv_ns: pdv_p999_ns(&hist),
            leg_skew_ns: self.leg_skew(cur),
        })
    }

    fn leg_skew(&self, cur: &GcRtpEvent) -> Option<i64> {
        let other_leg = match cur.leg {
            GC_LEG_A => GC_LEG_B,
            GC_LEG_B => GC_LEG_A,
            _ => return None,
        };
        let other = self.last.get(&(cur.ssrc, other_leg))?;
        let rate: i64 = if cur.essence == GC_ESS_AUDIO {
            48_000
        } else {
            90_000
        };
        let arrival = cur.t_tai_ns as i64 - other.t_tai_ns as i64;
        let ticks = cur.last_rtp_ts.wrapping_sub(other.last_rtp_ts) as i32;
        let media = i64::from(ticks) * 1_000_000_000 / rate;
        let skew = (arrival - media).abs();
        (skew < MAX_PLAUSIBLE_SKEW_NS).then_some(skew)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::GC_ESS_VIDEO;
    use crate::test_util::rtp_event;

    #[test]
    fn bucket_bounds_are_strictly_increasing() {
        for i in 1..GC_IAT_BUCKETS {
            assert!(bucket_upper_ns(i) > bucket_upper_ns(i - 1));
        }
        assert_eq!(bucket_upper_ns(0), 320);
        assert_eq!(bucket_upper_ns(4), 640);
    }

    #[test]
    fn pdv_is_zero_for_a_single_bucket_and_grows_with_a_tail() {
        let mut h = [0u32; GC_IAT_BUCKETS];
        h[20] = 1000;
        assert_eq!(pdv_p999_ns(&h), Some(0));
        h[40] = 5;
        assert_eq!(
            pdv_p999_ns(&h),
            Some(bucket_upper_ns(40) - bucket_upper_ns(20))
        );
    }

    #[test]
    fn reports_only_the_difference_since_last_window() {
        let mut t = RtpTracker::new();
        let mut e = rtp_event(1, GC_LEG_A, GC_ESS_VIDEO);
        e.recv = 100;
        e.lost = 3;
        assert_eq!(t.update(&e).unwrap().lost, 3);
        e.recv = 150;
        e.lost = 4;
        let w = t.update(&e).unwrap();
        assert_eq!((w.recv, w.lost), (50, 1));
        assert!(t.update(&e).is_none());
    }

    #[test]
    fn measures_skew_between_redundant_legs() {
        let mut t = RtpTracker::new();
        let mut a = rtp_event(7, GC_LEG_A, GC_ESS_VIDEO);
        a.recv = 1;
        a.t_tai_ns = 1_000_000;
        a.last_rtp_ts = 900;
        t.update(&a);
        let mut b = rtp_event(7, GC_LEG_B, GC_ESS_VIDEO);
        b.recv = 1;
        b.last_rtp_ts = 990; // +90 tick = +1 ms medya zamanı
        b.t_tai_ns = 1_000_000 + 1_000_000 + 5_000;
        assert_eq!(t.update(&b).unwrap().leg_skew_ns, Some(5_000));
    }
}
