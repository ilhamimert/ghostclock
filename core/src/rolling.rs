//! Kayan pencereli offset dağılımı — sürekli yeniden kalibrasyon (mimari §7).
//!
//! Gün başına bir log-lineer histogram (256 kova, oktav başına 8) tutulur.
//! Yüzdelik, kovanın ÜST sınırı olarak döner: en çok %12,5 yukarı yanlılık,
//! yani muhafazakâr yön. 30 günlük pencere bacak başına ~30 KB'tır.
//! 2^34 ns'den (~17 s) büyük değerler son kovada toplanır.

use std::collections::VecDeque;

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::calibrate::Proposal;
use crate::config::Thresholds;

pub const BUCKETS: usize = 256;
const SECS_PER_DAY: i64 = 86_400;

pub fn bucket_of(v: u64) -> usize {
    if v < 8 {
        return v as usize;
    }
    let octave = 63 - v.leading_zeros();
    let idx = (octave - 2) as usize * 8 + ((v >> (octave - 3)) & 7) as usize;
    idx.min(BUCKETS - 1)
}

/// `i`. kovaya düşen en büyük değer.
pub fn bucket_upper(i: usize) -> u64 {
    let i = i.min(BUCKETS - 1);
    if i < 8 {
        return i as u64;
    }
    let octave = i / 8 + 2;
    ((9 + (i % 8) as u64) << (octave - 3)) - 1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DayHist {
    /// Unix gün numarası (UTC).
    pub day: i64,
    pub counts: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollingQuantile {
    max_days: u32,
    days: VecDeque<DayHist>,
    /// Saat güvenilmezken gün açılmaz ve atılmaz (bkz `clock_guard`).
    #[serde(skip)]
    eviction_hold: bool,
}

impl RollingQuantile {
    pub fn new(max_days: u32) -> Self {
        Self {
            max_days: max_days.max(1),
            days: VecDeque::new(),
            eviction_hold: false,
        }
    }

    pub fn set_eviction_hold(&mut self, hold: bool) {
        self.eviction_hold = hold;
    }

    /// Kaydedilmiş pencere bu zamanla tutarlı mı? En yeni gün pencerenin
    /// tamamını attıracak kadar eski ya da (bir günden fazla) gelecekteyse
    /// değildir: saat ajan kapalıyken veya kayıt sırasında sıçramıştır.
    pub fn fits_clock(&self, unix_s: i64) -> bool {
        let today = unix_s.div_euclid(SECS_PER_DAY);
        let oldest_kept = today.saturating_sub(i64::from(self.max_days) - 1);
        self.days.back().map_or(true, |d| {
            (oldest_kept..=today.saturating_add(1)).contains(&d.day)
        })
    }

    /// Saat geri atlarsa örnek mevcut güne eklenir; o gün yoksa yok sayılır.
    /// `eviction_hold` açıkken örnek zamana bakılmadan en yeni güne yazılır.
    pub fn push(&mut self, abs_offset_ns: u64, unix_s: i64) {
        let newest = self.days.back().filter(|_| self.eviction_hold);
        let day = newest.map_or_else(|| unix_s.div_euclid(SECS_PER_DAY), |d| d.day);
        if self.days.back().map_or(true, |last| day > last.day) {
            self.days.push_back(DayHist {
                day,
                counts: vec![0; BUCKETS],
            });
            self.evict();
        }
        let slot = self.days.iter_mut().rev().find(|d| d.day == day);
        if let Some(c) = slot.and_then(|d| d.counts.get_mut(bucket_of(abs_offset_ns))) {
            *c = c.saturating_add(1);
        }
    }

    /// En yeni güne göre pencere dışında kalan günleri at.
    fn evict(&mut self) {
        let Some(newest) = self.days.back().map(|d| d.day) else {
            return;
        };
        let oldest_kept = newest.saturating_sub(i64::from(self.max_days) - 1);
        while self.days.front().is_some_and(|d| d.day < oldest_kept) {
            self.days.pop_front();
        }
    }

    pub fn count(&self) -> u64 {
        self.days
            .iter()
            .flat_map(|d| d.counts.iter())
            .map(|&c| u64::from(c))
            .sum()
    }

    /// `q` yüzdeliğinin düştüğü kovanın üst sınırı; veri yoksa `None`.
    pub fn quantile_upper(&self, q: f64) -> Option<u64> {
        let total = self.count();
        if total == 0 {
            return None;
        }
        let rank = ((total as f64 * q).ceil() as u64).clamp(1, total);
        let in_bucket = |i: usize| -> u64 {
            self.days
                .iter()
                .filter_map(|d| d.counts.get(i))
                .map(|&c| u64::from(c))
                .sum()
        };
        let mut acc = 0u64;
        (0..BUCKETS)
            .find(|&i| {
                acc += in_bucket(i);
                acc >= rank
            })
            .map(bucket_upper)
    }

    pub fn propose(&self, spec_floor_ns: i64, k: f64, min_samples: u64) -> Option<Proposal> {
        let total = self.count();
        if total < min_samples.max(1) {
            return None;
        }
        let p999 = i64::try_from(self.quantile_upper(0.999)?).unwrap_or(i64::MAX);
        let samples = usize::try_from(total).unwrap_or(usize::MAX);
        Some(Proposal::from_p999(samples, p999, spec_floor_ns, k))
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).context("kayan dağılım JSON'a yazılamadı")
    }

    /// Kaydedilmiş durumu doğrulayarak yükle; `max_days` güncel ayardan gelir.
    pub fn from_json(text: &str, max_days: u32) -> Result<Self> {
        let mut state: Self =
            serde_json::from_str(text).context("kayan dağılım JSON'u ayrıştırılamadı")?;
        ensure!(
            state.days.iter().all(|d| d.counts.len() == BUCKETS),
            "kayan dağılım: kova sayısı {BUCKETS} olmalı"
        );
        let mut pairs = state.days.iter().zip(state.days.iter().skip(1));
        ensure!(
            pairs.all(|(a, b)| a.day < b.day),
            "kayan dağılım: günler artan sırada olmalı"
        );
        state.max_days = max_days.max(1);
        state.evict();
        Ok(state)
    }
}

/// Öneriyi güvenli banda sıkıştır: yapılandırılan değerin ALTINA inmez (spec
/// zemini) ve `max_raise_factor` katını aşmaz. Dönüş: (suspect, degraded, critical).
pub fn bounded_thresholds(
    p: &Proposal,
    configured: &Thresholds,
    max_raise_factor: f64,
) -> (i64, i64, i64) {
    let factor = max_raise_factor.max(1.0);
    let bound = |floor: i64, proposed: i64| {
        let ceiling = (floor as f64 * factor).round() as i64;
        floor.max(proposed).min(ceiling)
    };
    (
        bound(configured.suspect_offset_ns, p.suspect_offset_ns),
        bound(configured.degraded_offset_ns, p.degraded_offset_ns),
        bound(configured.critical_offset_ns, p.critical_offset_ns),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Thresholds;

    const DAY: i64 = 86_400;

    fn filled(n: usize, v: u64) -> RollingQuantile {
        let mut r = RollingQuantile::new(30);
        for _ in 0..n {
            r.push(v, 0);
        }
        r
    }

    #[test]
    fn bucket_bounds_contain_the_value_within_an_eighth() {
        let mut v = 0u64;
        while v <= 10_000_000_000 {
            let upper = bucket_upper(bucket_of(v));
            assert!(v <= upper && upper <= v + v / 8 + 1, "v={v} upper={upper}");
            v = v + v / 97 + 1;
        }
        for i in 1..BUCKETS {
            assert!(bucket_upper(i) > bucket_upper(i - 1), "i={i}");
        }
        assert_eq!(
            (bucket_upper(8), bucket_upper(15), bucket_upper(16)),
            (8, 15, 17)
        );
        assert_eq!(bucket_of(u64::MAX), BUCKETS - 1);
    }

    #[test]
    fn quantile_of_a_known_distribution() {
        let mut r = RollingQuantile::new(30);
        assert_eq!(r.quantile_upper(0.5), None);
        for v in 1..=1000u64 {
            r.push(v, 0);
        }
        assert_eq!(r.count(), 1000);
        for (q, exact) in [(0.5, 500u64), (0.999, 999), (1.0, 1000)] {
            let got = r.quantile_upper(q).unwrap();
            assert!(
                exact <= got && got <= exact + exact / 8 + 1,
                "q={q} got={got}"
            );
        }
    }

    #[test]
    fn old_days_are_evicted() {
        let mut r = RollingQuantile::new(2);
        r.push(1, 0);
        r.push(1, DAY);
        assert_eq!(r.count(), 2);
        r.push(1, 2 * DAY);
        assert_eq!(r.count(), 2);
        r.push(1, 10 * DAY);
        assert_eq!(r.count(), 1);
    }

    #[test]
    fn clock_step_backwards_uses_an_existing_day_or_is_ignored() {
        let mut r = RollingQuantile::new(30);
        r.push(1, 5 * DAY);
        r.push(1, 7 * DAY);
        r.push(1, 5 * DAY + 10);
        assert_eq!(r.count(), 3);
        r.push(1, 6 * DAY);
        r.push(1, DAY);
        assert_eq!(r.count(), 3);
    }

    #[test]
    fn eviction_hold_keeps_the_histogram_across_a_clock_jump() {
        let mut r = RollingQuantile::new(2);
        r.push(1, 5 * DAY);
        r.set_eviction_hold(true);
        r.push(1, 500 * DAY);
        r.push(1, DAY);
        assert_eq!(r.count(), 3);
        // Gelecek tarihli gün kovası oluşmaz: koruma kalkınca veri silinmez.
        r.set_eviction_hold(false);
        r.push(1, 6 * DAY);
        assert_eq!(r.count(), 4);
        let mut empty = RollingQuantile::new(2);
        empty.set_eviction_hold(true);
        empty.push(1, 0);
        assert_eq!(empty.count(), 1);
    }

    #[test]
    fn stored_window_must_fit_the_current_clock() {
        let mut r = RollingQuantile::new(30);
        assert!(r.fits_clock(1000 * DAY));
        r.push(1, 100 * DAY);
        assert!(r.fits_clock(129 * DAY));
        assert!(!r.fits_clock(130 * DAY));
        // Gelecek tarihli kayıt: saat o sırada ileri sıçramış demektir.
        assert!(r.fits_clock(99 * DAY));
        assert!(!r.fits_clock(98 * DAY));
    }

    #[test]
    fn json_round_trip_reapplies_max_days() {
        let mut r = RollingQuantile::new(30);
        for d in 0..5 {
            r.push(100 * (d + 1) as u64, d * DAY);
        }
        let text = r.to_json().unwrap();
        let back = RollingQuantile::from_json(&text, 30).unwrap();
        assert_eq!(back.count(), 5);
        assert_eq!(back.quantile_upper(1.0), r.quantile_upper(1.0));
        assert_eq!(RollingQuantile::from_json(&text, 2).unwrap().count(), 2);
    }

    #[test]
    fn corrupt_state_is_rejected() {
        let short = r#"{"max_days":30,"days":[{"day":1,"counts":[1,2,3]}]}"#;
        assert!(RollingQuantile::from_json(short, 30).is_err());
        assert!(RollingQuantile::from_json("{", 30).is_err());
        let zeros = vec!["0"; BUCKETS].join(",");
        let day = format!(r#"{{"day":1,"counts":[{zeros}]}}"#);
        let twice = format!(r#"{{"max_days":30,"days":[{day},{day}]}}"#);
        assert!(RollingQuantile::from_json(&twice, 30).is_err());
    }

    #[test]
    fn proposal_needs_min_samples_and_respects_the_floor() {
        let r = filled(100, 40);
        assert!(r.propose(1_000, 2.0, 101).is_none());
        let p = r.propose(1_000, 2.0, 100).unwrap();
        assert_eq!((p.samples, p.degraded_offset_ns), (100, 1_000));
        assert!(RollingQuantile::new(30).propose(1_000, 2.0, 0).is_none());
    }

    #[test]
    fn thresholds_stay_ordered_and_inside_the_configured_band() {
        let c = Thresholds::default();
        for p999 in [0, 100, 600, 1_000, 1_500, 5_000, i64::MAX] {
            let p = Proposal::from_p999(1, p999, 0, 1.5);
            let (s, d, k) = bounded_thresholds(&p, &c, 2.0);
            assert!(0 < s && s <= d && d <= k, "p999={p999}: {s} {d} {k}");
            assert!(s >= c.suspect_offset_ns && s <= 2 * c.suspect_offset_ns);
            assert!(d >= c.degraded_offset_ns && d <= 2 * c.degraded_offset_ns);
            assert!(k >= c.critical_offset_ns && k <= 2 * c.critical_offset_ns);
        }
    }
}
