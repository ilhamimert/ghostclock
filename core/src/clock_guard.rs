//! Duvar saati sıçraması koruması.
//!
//! Örnek dosyalarının saklama süresi ve kayan histogramın gün penceresi duvar
//! saatine bağlıdır; bu saat ise ajanın İZLEDİĞİ şeyin kendisidir. Duvar
//! saatindeki ilerleme monotonik saatten ayrışırsa çağıran silme ve pencere
//! dışı atma işlemlerini durdurur. Karşılaştırma açılıştaki çapaya göredir:
//! sıçrama geri alınana (veya ajan yeniden başlayana) kadar güven dönmez.
//! Ajan kapalıyken oluşan sıçramayı bu yapı göremez; o durum açılışta
//! `SampleLog::would_discard_all` ve `RollingQuantile::fits_clock` ile ele alınır.

use std::time::{Duration, Instant};

/// Bundan büyük ayrışma sıçrama sayılır.
pub const MAX_SKEW: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy)]
pub struct ClockGuard {
    anchor_wall_ms: u64,
    anchor: Instant,
}

impl ClockGuard {
    pub fn new(wall_ms: u64, now: Instant) -> Self {
        Self {
            anchor_wall_ms: wall_ms,
            anchor: now,
        }
    }

    /// Duvar saati ilerlemesi eksi monotonik ilerleme (ms).
    pub fn skew_ms(&self, wall_ms: u64, now: Instant) -> i64 {
        let mono = now.saturating_duration_since(self.anchor).as_millis();
        let wall = i128::from(wall_ms) - i128::from(self.anchor_wall_ms);
        let skew = wall - i128::try_from(mono).unwrap_or(i128::MAX);
        skew.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    }

    /// Duvar saatine dayanan silme işlemleri yapılabilir mi?
    pub fn trusted(&self, wall_ms: u64, now: Instant) -> bool {
        u128::from(self.skew_ms(wall_ms, now).unsigned_abs()) <= MAX_SKEW.as_millis()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    const T0_MS: u64 = 1_800_000_000_000;

    fn at(secs: u64) -> (Instant, ClockGuard) {
        let now = Instant::now();
        (now + Duration::from_secs(secs), ClockGuard::new(T0_MS, now))
    }

    #[test]
    fn wall_clock_following_monotonic_time_is_trusted() {
        let (now, g) = at(3600);
        assert!(g.trusted(T0_MS + 3_600_000, now));
        // Küçük düzeltmeler (ör. 37 s'lik ölçek adımı) sıçrama sayılmaz.
        assert!(g.trusted(T0_MS + 3_637_000, now));
        assert!(g.trusted(T0_MS + 3_563_000, now));
    }

    #[test]
    fn jump_in_either_direction_is_not_trusted_until_it_is_undone() {
        let (now, g) = at(10);
        assert!(!g.trusted(T0_MS + 86_400_000 * 40, now));
        assert!(!g.trusted(T0_MS - 3_600_000, now));
        assert!(g.trusted(T0_MS + 10_000, now));
        assert_eq!(g.skew_ms(T0_MS + 3_610_000, now), 3_600_000);
    }
}
