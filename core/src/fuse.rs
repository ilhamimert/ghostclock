//! Time Health Engine — çok kaynaklı füzyon + sağlık skoru (mimari §5, §6).
//!
//! Girdi kaynakları:
//!   - eBPF PTP olayları  (paket patolojisi, Announce GM kalitesi)
//!   - userspace HW t2    (SO_TIMESTAMPING; hwts.rs)
//!   - ptp4l Tier 0       (üretim servo snapshot)
//!   - ptp4l Tier 2       (monitor-only; bağımsız 2. offset)
//!
//! Çıktı:
//!   - `offset_ns ± offset_conf_ns`  (kaynak uyumundan türetilen güven)
//!   - alt skorlar + toplam `health` (0..100) + `confidence` (0..1)
//!   - `state::Inputs`  (durum makinesine)

use std::time::Instant;

use crate::abi::{GcPtpEvent, PortIdentity, GC_PTP_ANNOUNCE, GC_PTP_FOLLOW_UP, GC_PTP_SYNC};
use crate::baseline::{Cusum, CusumState, Ewma, RunningMad};
use crate::gm::{GmInfo, GmTracker};
use crate::msg_health::MsgHealth;
use crate::ptp4l::Ptp4lSnapshot;
use crate::state::Inputs;
use crate::sync_correlate::SyncCorrelator;

/// Ağırlıklar — mimari §6.1 (tasarım başlangıcı; kalibrasyonla değişir).
mod w {
    pub const OFFSET: f64 = 0.25;
    pub const PDV: f64 = 0.15;
    pub const PATH_DELAY: f64 = 0.12;
    pub const ASYMMETRY: f64 = 0.10;
    pub const GM_STABILITY: f64 = 0.15;
    pub const SERVO: f64 = 0.10;
    pub const RTP: f64 = 0.08;
    pub const MSG: f64 = 0.05;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SubScores {
    pub offset: f64,
    pub pdv: f64,
    pub path_delay: f64,
    pub asymmetry: f64,
    pub gm_stability: f64,
    pub servo: f64,
    pub rtp: f64,
    pub msg: f64,
}

impl SubScores {
    fn health(&self) -> f64 {
        100.0
            * (w::OFFSET * self.offset
                + w::PDV * self.pdv
                + w::PATH_DELAY * self.path_delay
                + w::ASYMMETRY * self.asymmetry
                + w::GM_STABILITY * self.gm_stability
                + w::SERVO * self.servo
                + w::RTP * self.rtp
                + w::MSG * self.msg)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FusedOutput {
    pub offset_ns: i64,
    pub offset_conf_ns: i64,
    pub mean_path_delay_ns: f64,
    pub anomaly_score: f64,
    pub health: f64,
    pub confidence: f64,
    pub sub: SubScores,
}

/// Bir füzyon adımının girdileri.
pub struct TickInput<'a> {
    pub tier0: Option<&'a Ptp4lSnapshot>,
    pub tier2: Option<&'a Ptp4lSnapshot>,
    /// Userspace HW/SW t2'den bağımsız (Tier 1) offset.
    pub hw_t2_offset_ns: Option<i64>,
    pub pdv_ns: Option<f64>,
    pub rtp_degraded: bool,
    pub now: Instant,
}

pub struct HealthEngine {
    // baseline detektörleri (per node/iface/leg — burada tek instance)
    offset_mad: RunningMad,
    offset_cusum: Cusum, // hedef SABİT — holdover drifti
    pdv_ewma: Ewma,
    mpd_mad: RunningMad,

    gm: GmTracker,
    msg: MsgHealth,

    // Sync↔Follow_Up eşleştirici (two-step) + son çözülen gerçek t1 (mimari §16).
    // Sync'in KENDİ originTimestamp'i two-step modda anlamsızdır (gerçek ptp4l
    // trafiğinde gözlemlenen: sıfır placeholder) — bu yüzden ham last_sync
    // tutmak yerine SyncCorrelator kullanılır (bkz sync_correlate.rs).
    sync_correlator: SyncCorrelator,
    last_resolved_t1_ns: Option<i64>,
    // spec zemini (mimari §7.2) — ns
    spec_floor_ns: i64,
}

impl HealthEngine {
    pub fn new(spec_floor_ns: i64) -> Self {
        Self {
            offset_mad: RunningMad::new(600),           // ~5 dk @ ~2 Hz
            offset_cusum: Cusum::new(0.0, 20.0, 400.0), // ns; kalibre edilecek
            pdv_ewma: Ewma::new(0.1),
            mpd_mad: RunningMad::new(600),
            gm: GmTracker::new(),
            msg: MsgHealth::new(),
            sync_correlator: SyncCorrelator::new(),
            last_resolved_t1_ns: None,
            spec_floor_ns,
        }
    }

    /// En son çözülen gerçek t1 (ns) — Tier 1'in (`hwts.rs`) HW t2 ile
    /// birleştirip bağımsız offset hesaplaması için kullanacağı değer.
    pub fn last_resolved_t1_ns(&self) -> Option<i64> {
        self.last_resolved_t1_ns
    }

    /// En son t1'i çözülen Sync'in varış anı (eBPF yazılım saati).
    pub fn last_sync_arrival_ns(&self) -> Option<u64> {
        self.sync_correlator.resolved_arrival_ns()
    }

    pub fn gm(&self) -> &GmTracker {
        &self.gm
    }

    pub fn msg_health(&self) -> &MsgHealth {
        &self.msg
    }

    /// eBPF'ten gelen bir PTP olayını yut. Gerçek t1 çözüldüyse (Sync tek
    /// adımda hemen, two-step'te eşleşen Follow_Up gelince) `(port, seqId, t1)`
    /// döner — çağıran (main.rs) bunu `hwts::HwTimestamper::take(port, seqId,
    /// GC_PTP_SYNC)` ile kendi t2'siyle eşleyip Tier 1 offset'i hesaplar.
    /// `port`/`seqId`, Sync ile Follow_Up arasında protokol gereği aynıdır.
    pub fn on_ptp_event(&mut self, ev: &GcPtpEvent) -> Option<(PortIdentity, u16, i64)> {
        let now = Instant::now();
        self.msg.observe(ev, now);
        let mut resolved = None;
        if ev.msg_type == GC_PTP_SYNC || ev.msg_type == GC_PTP_FOLLOW_UP {
            if let Some(t1) = self.sync_correlator.ingest(ev) {
                self.last_resolved_t1_ns = Some(t1);
                resolved = Some((PortIdentity::from_ptp(ev), ev.sequence_id, t1));
            }
        }
        if ev.msg_type == GC_PTP_ANNOUNCE {
            self.gm.observe(
                GmInfo {
                    identity: ev.gm_identity,
                    clock_class: ev.gm_clock_class,
                    priority1: ev.gm_priority1,
                    priority2: ev.gm_priority2,
                },
                now,
            );
        }
        resolved
    }

    /// Periyodik füzyon adımı.
    pub fn tick(&mut self, input: TickInput<'_>) -> (FusedOutput, Inputs) {
        let TickInput {
            tier0,
            tier2,
            hw_t2_offset_ns,
            pdv_ns,
            rtp_degraded,
            now,
        } = input;

        // --- offset füzyonu + güven ---
        let mut samples: Vec<f64> = Vec::with_capacity(3);
        if let Some(t0) = tier0.and_then(|s| s.time_status) {
            samples.push(t0.master_offset_ns as f64);
        }
        if let Some(t2) = tier2.and_then(|s| s.time_status) {
            samples.push(t2.master_offset_ns as f64);
        }
        if let Some(t1) = hw_t2_offset_ns {
            samples.push(t1 as f64);
        }

        let (offset_ns, offset_conf_ns) = fuse_offset(&samples);
        let abs_off = offset_ns.unsigned_abs() as i64;

        // Ölçüm yoksa baseline'a "0 ns" yazılmaz; yoksa sahte sıfırlar öğrenilir.
        let (cusum, z) = if samples.is_empty() {
            (CusumState::Ok, 0.0)
        } else {
            let z = self.offset_mad.robust_z(offset_ns as f64, 2.0);
            self.offset_mad.push(offset_ns as f64);
            (self.offset_cusum.update(offset_ns as f64), z)
        };

        // --- mean path delay ---
        let mpd = tier0
            .and_then(|s| s.current)
            .map(|c| c.mean_path_delay_ns)
            .unwrap_or(0.0);
        if mpd > 0.0 {
            self.mpd_mad.push(mpd);
        }
        let mpd_z = self.mpd_mad.robust_z(mpd, 50.0);
        let path_delay_anomaly = mpd_z.abs() > 6.0;

        // --- pdv: yeni örnek, ÖNCEKİ dağılıma göre kıyaslanır ---
        let pdv_trend_up = pdv_ns.is_some_and(|p| {
            let up = self.pdv_ewma.inited()
                && p > self.pdv_ewma.mean + (3.0 * self.pdv_ewma.std()).max(self.pdv_ewma.mean);
            self.pdv_ewma.update(p);
            up
        });

        // --- GM stabilite ---
        if let Some(p) = tier0.and_then(|s| s.parent) {
            if self.gm.current().is_none() {
                self.gm.observe(
                    GmInfo {
                        identity: p.gm_identity,
                        clock_class: p.gm_clock_class,
                        priority1: p.gm_priority1,
                        priority2: p.gm_priority2,
                    },
                    now,
                );
            }
        }
        let gm_identity_changed = self.gm.identity_changed(now);
        let gm_priority_changed = self.gm.priority_changed(now);
        let gm_clock_class = self.gm.current().map_or(248, |g| g.clock_class);

        // --- servo ---
        let servo_locked = tier0.map(|s| s.servo_locked).unwrap_or(false);
        let servo_holdover = gm_clock_class == 7 || (52..187).contains(&gm_clock_class);
        let servo_unlocked = tier0
            .and_then(|s| s.port_state)
            .map(|ps| !matches!(ps, crate::ptp4l::PortState::Slave))
            .unwrap_or(false);

        // --- tier ayrışması ---
        let tier_disagreement_ns = if samples.len() >= 2 {
            let mx = samples.iter().cloned().fold(f64::MIN, f64::max);
            let mn = samples.iter().cloned().fold(f64::MAX, f64::min);
            (mx - mn) as i64
        } else {
            0
        };

        // --- alt skorlar (1.0 = sağlıklı, 0.0 = kötü) ---
        let sub = SubScores {
            offset: score_linear(
                abs_off as f64,
                self.spec_floor_ns as f64,
                self.spec_floor_ns as f64 * 4.0,
            ),
            pdv: if pdv_trend_up { 0.4 } else { 1.0 },
            path_delay: if path_delay_anomaly { 0.3 } else { 1.0 },
            asymmetry: score_linear(mpd_z.abs(), 3.0, 10.0),
            gm_stability: gm_class_score(gm_clock_class, gm_identity_changed),
            servo: if servo_unlocked {
                0.0
            } else if servo_holdover {
                0.4
            } else if servo_locked {
                1.0
            } else {
                0.7
            },
            rtp: if rtp_degraded { 0.2 } else { 1.0 },
            msg: self.msg.take_score(now),
        };

        // --- anomali skoru: MAD z + CUSUM birleşimi, 0..1 ---
        let anomaly_score = {
            let za = (z.abs() / 12.0).clamp(0.0, 1.0);
            let ca = match cusum {
                CusumState::Ok => 0.0,
                _ => 0.6,
            };
            za.max(ca)
        };

        // --- güven: kaynak sayısı + uyum ---
        let confidence = {
            let n = samples.len() as f64;
            let agree = if tier_disagreement_ns.abs() as f64 <= 50.0 {
                1.0
            } else {
                (200.0 / (tier_disagreement_ns.abs() as f64).max(1.0)).clamp(0.0, 1.0)
            };
            if samples.is_empty() {
                0.0
            } else {
                ((n / 3.0) * 0.6 + agree * 0.4).clamp(0.0, 1.0)
            }
        };

        let out = FusedOutput {
            offset_ns,
            offset_conf_ns,
            mean_path_delay_ns: mpd,
            anomaly_score,
            health: sub.health(),
            confidence,
            sub,
        };

        let inputs = Inputs {
            abs_offset_ns: abs_off,
            anomaly_score,
            pdv_trend_up,
            servo_holdover,
            servo_unlocked,
            path_delay_anomaly,
            gm_identity_changed,
            gm_priority_changed,
            rtp_path_degraded: rtp_degraded,
            ptp_timeout: self.msg.timed_out(now),
            tier_disagreement_ns,
            confidence,
        };

        (out, inputs)
    }
}

/// Birden çok bağımsız offset ölçümünü birleştir: medyan + yayılım -> güven.
fn fuse_offset(samples: &[f64]) -> (i64, i64) {
    if samples.is_empty() {
        return (0, i64::MAX);
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let med = s[s.len() / 2];
    let spread = s.last().unwrap() - s.first().unwrap();
    // güven aralığı ~ yayılım/2 (tek örnekte geniş)
    let conf = if s.len() == 1 {
        500
    } else {
        (spread / 2.0).abs() as i64 + 20
    };
    (med.round() as i64, conf)
}

/// x <= good -> 1.0 ; x >= bad -> 0.0 ; arası lineer.
fn score_linear(x: f64, good: f64, bad: f64) -> f64 {
    if bad <= good {
        return if x <= good { 1.0 } else { 0.0 };
    }
    (1.0 - (x - good) / (bad - good)).clamp(0.0, 1.0)
}

/// GM clockClass -> sağlık (6 = kilitli iyi ... 248 = free-run kötü).
fn gm_class_score(class: u8, identity_changed: bool) -> f64 {
    let base: f64 = match class {
        6 => 1.0,
        7 => 0.5,                            // holdover içinde
        c if (52..187).contains(&c) => 0.25, // holdover spec dışı
        13 | 14 => 0.8,                      // application-specific
        c if c >= 187 => 0.1,
        _ => 0.3,
    };
    if identity_changed {
        base.min(0.5)
    } else {
        base
    }
}
