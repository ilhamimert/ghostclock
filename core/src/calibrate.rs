//! Baseline'dan eşik türetme (mimari §7): `max(spec_floor, p99.9 × k)`.

/// 72 saat @ 2 Hz; dolunca en eskiler atılır.
const MAX_SAMPLES: usize = 600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proposal {
    pub samples: usize,
    pub p999_abs_offset_ns: i64,
    pub suspect_offset_ns: i64,
    pub degraded_offset_ns: i64,
    pub critical_offset_ns: i64,
}

impl Proposal {
    /// p99.9 |offset| değerinden eşik türet: `degraded = max(zemin, p999 × k)`.
    pub fn from_p999(samples: usize, p999: i64, spec_floor_ns: i64, k: f64) -> Self {
        let degraded = spec_floor_ns.max((p999 as f64 * k).ceil() as i64);
        Self {
            samples,
            p999_abs_offset_ns: p999,
            suspect_offset_ns: (degraded / 2).max(1),
            degraded_offset_ns: degraded,
            critical_offset_ns: degraded.saturating_mul(2),
        }
    }

    pub fn to_toml(&self) -> String {
        format!(
            "# {} örnekten türetildi; p99.9 |offset| = {} ns\n[thresholds]\n\
             suspect_offset_ns = {}\ndegraded_offset_ns = {}\ncritical_offset_ns = {}\n",
            self.samples,
            self.p999_abs_offset_ns,
            self.suspect_offset_ns,
            self.degraded_offset_ns,
            self.critical_offset_ns
        )
    }
}

#[derive(Debug, Default)]
pub struct Calibrator {
    samples: std::collections::VecDeque<i64>,
}

impl Calibrator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ölçümsüz (`confidence == 0`) örnekler baseline'a girmez.
    pub fn push(&mut self, offset_ns: i64, confidence: f64) {
        if confidence <= 0.0 {
            return;
        }
        if self.samples.len() == MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(offset_ns.saturating_abs());
    }

    /// `spec_floor_ns`: tesis SLA zemini — öğrenilen eşik bunun altına inmez.
    pub fn propose(&self, spec_floor_ns: i64, k: f64, min_samples: usize) -> Option<Proposal> {
        if self.samples.len() < min_samples.max(1) {
            return None;
        }
        let mut s: Vec<i64> = self.samples.iter().copied().collect();
        s.sort_unstable();
        let rank = ((s.len() - 1) as f64 * 0.999).round() as usize;
        let p999 = *s.get(rank)?;
        Some(Proposal::from_p999(s.len(), p999, spec_floor_ns, k))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_floor_wins_over_a_quiet_baseline() {
        let mut c = Calibrator::new();
        for _ in 0..100 {
            c.push(-40, 1.0);
        }
        let p = c.propose(1_000, 3.0, 100).unwrap();
        assert_eq!(p.degraded_offset_ns, 1_000);
    }

    #[test]
    fn noisy_baseline_raises_thresholds() {
        let mut c = Calibrator::new();
        for _ in 0..100 {
            c.push(800, 1.0);
        }
        let p = c.propose(1_000, 2.0, 100).unwrap();
        assert_eq!(
            (
                p.suspect_offset_ns,
                p.degraded_offset_ns,
                p.critical_offset_ns
            ),
            (800, 1_600, 3_200)
        );
    }

    #[test]
    fn refuses_to_guess_from_too_little_data() {
        let mut c = Calibrator::new();
        c.push(10, 1.0);
        c.push(10, 0.0);
        assert!(c.propose(1_000, 3.0, 2).is_none());
    }

    #[test]
    fn from_p999_applies_floor_and_factor() {
        let p = Proposal::from_p999(10, 800, 1_000, 2.0);
        assert_eq!(
            (p.samples, p.p999_abs_offset_ns, p.suspect_offset_ns),
            (10, 800, 800)
        );
        assert_eq!((p.degraded_offset_ns, p.critical_offset_ns), (1_600, 3_200));
        assert_eq!(Proposal::from_p999(1, 0, 0, 2.0).suspect_offset_ns, 1);
    }
}
