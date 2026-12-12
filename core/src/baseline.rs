//! Yuvarlanan istatistik detektörleri (mimari §6.2, §7.3).
//!
//! - `RunningMad`: robust z-skoru (median + MAD) — ani sapma (spike)
//! - `Ewma`: üstel ağırlıklı ortalama — kısa/orta trend
//! - `Cusum`: birikimli toplam — yavaş drift (holdover başlangıcı);
//!   yuvarlanan baseline'dan BAĞIMSIZ çalışır
//!
//! Bu modül saf matematiktir; I/O yok, test edilebilir.

use std::collections::VecDeque;

/// Kayan pencerede median + MAD (Median Absolute Deviation).
/// Robust z = 0.6745 * (x - median) / MAD.
#[derive(Debug)]
pub struct RunningMad {
    window: VecDeque<f64>,
    cap: usize,
}

impl RunningMad {
    pub fn new(cap: usize) -> Self {
        Self {
            window: VecDeque::with_capacity(cap),
            cap: cap.max(8),
        }
    }

    pub fn push(&mut self, x: f64) {
        if self.window.len() == self.cap {
            self.window.pop_front();
        }
        self.window.push_back(x);
    }

    pub fn ready(&self) -> bool {
        self.window.len() >= self.cap / 2
    }

    fn sorted(&self) -> Vec<f64> {
        let mut v: Vec<f64> = self.window.iter().copied().collect();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v
    }

    fn median_of(v: &[f64]) -> f64 {
        if v.is_empty() {
            return 0.0;
        }
        let n = v.len();
        if n % 2 == 1 {
            v[n / 2]
        } else {
            0.5 * (v[n / 2 - 1] + v[n / 2])
        }
    }

    pub fn median(&self) -> f64 {
        Self::median_of(&self.sorted())
    }

    /// MAD (0 olabilir; çağıran taban ekler).
    pub fn mad(&self) -> f64 {
        let s = self.sorted();
        let m = Self::median_of(&s);
        let mut dev: Vec<f64> = s.iter().map(|x| (x - m).abs()).collect();
        dev.sort_by(|a, b| a.partial_cmp(b).unwrap());
        Self::median_of(&dev)
    }

    /// Robust z-skoru. `mad_floor` sıfır-MAD durumunu önler (örn. 1.0 ns).
    pub fn robust_z(&self, x: f64, mad_floor: f64) -> f64 {
        if !self.ready() {
            return 0.0;
        }
        let mad = self.mad().max(mad_floor);
        0.6745 * (x - self.median()) / mad
    }

    /// Kalibrasyon çıktısı: p-yüzdelik (kaba, lineer interpolasyonsuz).
    pub fn percentile(&self, p: f64) -> f64 {
        let s = self.sorted();
        if s.is_empty() {
            return 0.0;
        }
        let idx = ((p.clamp(0.0, 1.0)) * (s.len() - 1) as f64).round() as usize;
        s[idx]
    }
}

/// Üstel ağırlıklı hareketli ortalama + varyans (trend + gürültü tahmini).
#[derive(Debug, Clone, Copy)]
pub struct Ewma {
    alpha: f64,
    pub mean: f64,
    pub var: f64,
    inited: bool,
}

impl Ewma {
    pub fn new(alpha: f64) -> Self {
        Self {
            alpha: alpha.clamp(1e-4, 1.0),
            mean: 0.0,
            var: 0.0,
            inited: false,
        }
    }

    pub fn update(&mut self, x: f64) {
        if !self.inited {
            self.mean = x;
            self.var = 0.0;
            self.inited = true;
            return;
        }
        let d = x - self.mean;
        self.mean += self.alpha * d;
        self.var = (1.0 - self.alpha) * (self.var + self.alpha * d * d);
    }

    pub fn std(&self) -> f64 {
        self.var.max(0.0).sqrt()
    }

    pub fn inited(&self) -> bool {
        self.inited
    }
}

/// Tek taraflı CUSUM — pozitif ve negatif drift ayrı takip edilir.
/// `k` = izin verilen kayma (drift dead-band), `h` = alarm eşiği.
#[derive(Debug, Clone, Copy)]
pub struct Cusum {
    k: f64,
    h: f64,
    target: f64,
    pub hi: f64,
    pub lo: f64,
}

impl Cusum {
    pub fn new(target: f64, k: f64, h: f64) -> Self {
        Self {
            k,
            h,
            target,
            hi: 0.0,
            lo: 0.0,
        }
    }

    /// Baseline kaydığında hedef güncellenebilir; ama holdover tespiti için
    /// hedefi SABİT bırakmak istenir (mimari §7.5).
    pub fn set_target(&mut self, t: f64) {
        self.target = t;
    }

    pub fn update(&mut self, x: f64) -> CusumState {
        let d = x - self.target;
        let cap = 2.0 * self.h;
        self.hi = (self.hi + d - self.k).clamp(0.0, cap);
        self.lo = (self.lo - d - self.k).clamp(0.0, cap);
        if self.hi > self.h {
            CusumState::DriftUp
        } else if self.lo > self.h {
            CusumState::DriftDown
        } else {
            CusumState::Ok
        }
    }

    pub fn reset(&mut self) {
        self.hi = 0.0;
        self.lo = 0.0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CusumState {
    Ok,
    DriftUp,
    DriftDown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mad_flags_spike() {
        let mut m = RunningMad::new(64);
        for _ in 0..64 {
            m.push(100.0);
        }
        // sabit seri -> MAD 0; floor devreye girer, spike yine de büyük z verir
        assert!(m.robust_z(650.0, 1.0) > 10.0);
        assert!(m.robust_z(101.0, 1.0).abs() < 5.0);
    }

    #[test]
    fn cusum_catches_slow_drift() {
        let mut c = Cusum::new(0.0, 5.0, 40.0);
        let mut last = CusumState::Ok;
        for i in 0..50 {
            last = c.update(i as f64 * 2.0); // +2/örnek yavaş artış
        }
        assert_eq!(last, CusumState::DriftUp);
    }

    #[test]
    fn cusum_recovers_after_a_large_excursion() {
        let mut c = Cusum::new(0.0, 20.0, 400.0);
        for _ in 0..100 {
            c.update(5_000.0);
        }
        let mut last = CusumState::DriftUp;
        for _ in 0..40 {
            last = c.update(0.0);
        }
        assert_eq!(last, CusumState::Ok);
    }

    #[test]
    fn ewma_tracks_mean() {
        let mut e = Ewma::new(0.2);
        for _ in 0..100 {
            e.update(50.0);
        }
        assert!((e.mean - 50.0).abs() < 1e-6);
    }
}
