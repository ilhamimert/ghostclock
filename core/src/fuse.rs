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

use std::time::{Duration, Instant};

use crate::abi::{GcPtpEvent, PortIdentity, GC_PTP_ANNOUNCE, GC_PTP_FOLLOW_UP, GC_PTP_SYNC};
use crate::baseline::{Cusum, CusumState, Ewma, RunningMad};
use crate::gm::{GmInfo, GmTracker};
use crate::msg_health::MsgHealth;
use crate::ptp4l::Ptp4lSnapshot;
use crate::state::Inputs;
use crate::sync_correlate::SyncCorrelator;

/// Announce flagField `timeTraceable` biti.
const PTP_FLAG_TIME_TRACEABLE: u16 = 0x0010;

/// ptp4l zaman aşımı sayacı arttıktan sonra doğrulamanın tutulduğu süre.
const PTP4L_TIMEOUT_HOLD: Duration = Duration::from_secs(10);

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
    /// Bu adımda yeni bir ölçüm geldi (aynı ptp4l anlık görüntüsü tekrar
    /// okunmadı). Baseline, CUSUM ve ham kayıt yalnız taze ölçümle beslenir.
    pub fresh: bool,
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

    // Füzyon ~2 Hz, ptp4l yoklaması ~1 Hz: aynı anlık görüntü iki kez
    // sayılmasın diye son görülen ingress damgaları ve CUSUM durumu tutulur.
    last_t0_ingress: Option<i64>,
    last_t2_ingress: Option<i64>,
    last_cusum: CusumState,

    // ptp4l'in (announce, sync) zaman aşımı sayaçları ve son artış anı.
    last_service: Option<(u64, u64)>,
    ptp4l_timeout_at: Option<Instant>,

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
            last_t0_ingress: None,
            last_t2_ingress: None,
            last_cusum: CusumState::Ok,
            last_service: None,
            ptp4l_timeout_at: None,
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
                    time_traceable: Some(ev.flag_field & PTP_FLAG_TIME_TRACEABLE != 0),
                    variance: Some(ev.gm_offset_scaled_log_variance),
                },
                now,
            );
        }
        resolved
    }

    /// Periyodik füzyon adımı.
    pub fn tick(&mut self, input: TickInput<'_>) -> (FusedOutput, Inputs) {
        let m = self.measure(&input);
        self.observe_parent(input.tier0, input.now);
        self.observe_service_stats(input.tier0, input.now);
        let gm = self.gm_view(input.now);
        let servo = ServoState::read(input.tier0, gm.clock_class);
        let sub = self.sub_scores(&m, &gm, &servo, input.rtp_degraded, input.now);
        let anomaly_score = anomaly_of(m.z, m.cusum);

        let out = FusedOutput {
            offset_ns: m.offset_ns,
            offset_conf_ns: m.offset_conf_ns,
            mean_path_delay_ns: m.mpd_ns,
            anomaly_score,
            health: sub.health(),
            confidence: m.confidence,
            sub,
            fresh: m.fresh,
        };

        let inputs = Inputs {
            abs_offset_ns: m.abs_offset_ns(),
            anomaly_score,
            pdv_trend_up: m.pdv_trend_up,
            servo_holdover: servo.holdover,
            servo_unlocked: servo.unlocked,
            path_delay_anomaly: m.path_delay_anomaly(),
            gm_identity_changed: gm.identity_changed,
            gm_priority_changed: gm.priority_changed,
            gm_quality_degraded: gm.quality_degraded,
            rtp_path_degraded: input.rtp_degraded,
            ptp_timeout: self.msg.timed_out(input.now) || self.ptp4l_timed_out(input.now),
            tier_disagreement_ns: m.tier_disagreement_ns,
            confidence: m.confidence,
        };

        (out, inputs)
    }

    /// Announce/Sync zaman aşımı sayaçlarındaki ARTIŞ kanıttır. İlk gözlem yalnız
    /// tabandır; sayacın küçülmesi (ptp4l yeniden başladı) artış sayılmaz.
    fn observe_service_stats(&mut self, tier0: Option<&Ptp4lSnapshot>, now: Instant) {
        let Some(s) = tier0.and_then(|s| s.service_stats) else {
            return;
        };
        let current = (s.announce_timeout, s.sync_timeout);
        if let Some((announce, sync)) = self.last_service.replace(current) {
            if current.0.saturating_sub(announce) > 0 || current.1.saturating_sub(sync) > 0 {
                self.ptp4l_timeout_at = Some(now);
            }
        }
    }

    fn ptp4l_timed_out(&self, now: Instant) -> bool {
        self.ptp4l_timeout_at
            .is_some_and(|at| now.saturating_duration_since(at) <= PTP4L_TIMEOUT_HOLD)
    }

    /// Ölçümleri birleştirir ve baseline detektörlerini besler.
    fn measure(&mut self, input: &TickInput<'_>) -> Measurement {
        let samples = collect_offsets(input.tier0, input.tier2, input.hw_t2_offset_ns);
        let (offset_ns, offset_conf_ns) = fuse_offset(&samples);
        let tier_disagreement_ns = spread_ns(&samples);

        let t0_fresh = is_new_ingress(&mut self.last_t0_ingress, input.tier0);
        let t2_fresh = is_new_ingress(&mut self.last_t2_ingress, input.tier2);
        let fresh = t0_fresh || t2_fresh || input.hw_t2_offset_ns.is_some();

        // Ölçüm yoksa baseline'a "0 ns" yazılmaz; yoksa sahte sıfırlar öğrenilir.
        let measured = (!samples.is_empty()).then_some(offset_ns as f64);
        let (cusum, z) = self.observe_offset(measured, fresh);
        let (mpd_ns, mpd_z) = self.observe_path_delay(input.tier0, t0_fresh);

        Measurement {
            offset_ns,
            offset_conf_ns,
            tier_disagreement_ns,
            confidence: confidence_of(samples.len(), tier_disagreement_ns),
            fresh,
            cusum,
            z,
            mpd_ns,
            mpd_z,
            pdv_trend_up: self.observe_pdv(input.pdv_ns),
        }
    }

    /// Alt skorlar (1.0 = sağlıklı, 0.0 = kötü). Mesaj penceresini sıfırlar.
    fn sub_scores(
        &mut self,
        m: &Measurement,
        gm: &GmView,
        servo: &ServoState,
        rtp_degraded: bool,
        now: Instant,
    ) -> SubScores {
        SubScores {
            offset: score_linear(
                m.abs_offset_ns() as f64,
                self.spec_floor_ns as f64,
                self.spec_floor_ns as f64 * 4.0,
            ),
            pdv: if m.pdv_trend_up { 0.4 } else { 1.0 },
            path_delay: if m.path_delay_anomaly() { 0.3 } else { 1.0 },
            asymmetry: score_linear(m.mpd_z.abs(), 3.0, 10.0),
            gm_stability: gm_class_score(gm.clock_class, gm.identity_changed, gm.quality_degraded),
            servo: servo.score(),
            rtp: if rtp_degraded { 0.2 } else { 1.0 },
            msg: self.msg.take_score(now),
        }
    }

    fn gm_view(&self, now: Instant) -> GmView {
        GmView {
            clock_class: self.gm.current().map_or(248, |g| g.clock_class),
            identity_changed: self.gm.identity_changed(now),
            priority_changed: self.gm.priority_changed(now),
            quality_degraded: self.gm.quality_degraded(now),
        }
    }

    /// Dönüş: (CUSUM durumu, robust z). z her adımda hesaplanır; baseline ve
    /// CUSUM yalnız taze ölçümle güncellenir.
    fn observe_offset(&mut self, offset_ns: Option<f64>, fresh: bool) -> (CusumState, f64) {
        let Some(offset) = offset_ns else {
            return (CusumState::Ok, 0.0);
        };
        let z = self.offset_mad.robust_z(offset, 2.0);
        if fresh {
            self.offset_mad.push(offset);
            self.last_cusum = self.offset_cusum.update(offset);
        }
        (self.last_cusum, z)
    }

    /// Dönüş: (mean path delay, robust z). Ölçüm yoksa z = 0: eksik veri,
    /// "yol gecikmesi sıfıra düştü" anomalisi gibi yorumlanmaz.
    fn observe_path_delay(&mut self, tier0: Option<&Ptp4lSnapshot>, fresh: bool) -> (f64, f64) {
        let mpd = tier0
            .and_then(|s| s.current)
            .map_or(0.0, |c| c.mean_path_delay_ns);
        if mpd <= 0.0 {
            return (mpd, 0.0);
        }
        if fresh {
            self.mpd_mad.push(mpd);
        }
        (mpd, self.mpd_mad.robust_z(mpd, 50.0))
    }

    /// Yeni PDV örneği ÖNCEKİ dağılıma göre kıyaslanır.
    fn observe_pdv(&mut self, pdv_ns: Option<f64>) -> bool {
        pdv_ns.is_some_and(|p| {
            let up = self.pdv_ewma.inited()
                && p > self.pdv_ewma.mean + (3.0 * self.pdv_ewma.std()).max(self.pdv_ewma.mean);
            self.pdv_ewma.update(p);
            up
        })
    }

    /// Henüz Announce görülmediyse GM bilgisini ptp4l PARENT dataset'inden al.
    fn observe_parent(&mut self, tier0: Option<&Ptp4lSnapshot>, now: Instant) {
        let Some(p) = tier0.and_then(|s| s.parent) else {
            return;
        };
        if self.gm.current().is_some() {
            return;
        }
        self.gm.observe(
            GmInfo {
                identity: p.gm_identity,
                clock_class: p.gm_clock_class,
                priority1: p.gm_priority1,
                priority2: p.gm_priority2,
                time_traceable: None,
                variance: Some(p.gm_offset_scaled_log_variance),
            },
            now,
        );
    }
}

/// Bir füzyon adımının ölçüm özeti.
struct Measurement {
    offset_ns: i64,
    offset_conf_ns: i64,
    tier_disagreement_ns: i64,
    confidence: f64,
    fresh: bool,
    cusum: CusumState,
    z: f64,
    mpd_ns: f64,
    mpd_z: f64,
    pdv_trend_up: bool,
}

impl Measurement {
    fn abs_offset_ns(&self) -> i64 {
        self.offset_ns.unsigned_abs() as i64
    }

    fn path_delay_anomaly(&self) -> bool {
        self.mpd_z.abs() > 6.0
    }
}

/// GM izleyicinin bu andaki görünümü.
struct GmView {
    clock_class: u8,
    identity_changed: bool,
    priority_changed: bool,
    quality_degraded: bool,
}

/// Üretim servosunun füzyona giren durumu.
struct ServoState {
    locked: bool,
    holdover: bool,
    unlocked: bool,
}

impl ServoState {
    fn read(tier0: Option<&Ptp4lSnapshot>, gm_clock_class: u8) -> Self {
        Self {
            locked: tier0.is_some_and(|s| s.servo_locked),
            holdover: gm_clock_class == 7 || (52..187).contains(&gm_clock_class),
            unlocked: tier0
                .and_then(|s| s.port_state)
                .is_some_and(|ps| !matches!(ps, crate::ptp4l::PortState::Slave)),
        }
    }

    fn score(&self) -> f64 {
        if self.unlocked {
            0.0
        } else if self.holdover {
            0.4
        } else if self.locked {
            1.0
        } else {
            0.7
        }
    }
}

fn collect_offsets(
    tier0: Option<&Ptp4lSnapshot>,
    tier2: Option<&Ptp4lSnapshot>,
    hw_t2_offset_ns: Option<i64>,
) -> Vec<f64> {
    [tier0, tier2]
        .into_iter()
        .filter_map(|s| s.and_then(|s| s.time_status))
        .map(|t| t.master_offset_ns)
        .chain(hw_t2_offset_ns)
        .map(|o| o as f64)
        .collect()
}

/// Anlık görüntünün `ingress_time_ns`'i değiştiyse ölçüm yenidir.
fn is_new_ingress(last: &mut Option<i64>, snapshot: Option<&Ptp4lSnapshot>) -> bool {
    let Some(t) = snapshot.and_then(|s| s.time_status) else {
        return false;
    };
    last.replace(t.ingress_time_ns) != Some(t.ingress_time_ns)
}

/// Tier'lar arası ayrışma (en büyük − en küçük).
fn spread_ns(samples: &[f64]) -> i64 {
    if samples.len() < 2 {
        return 0;
    }
    let mx = samples.iter().copied().fold(f64::MIN, f64::max);
    let mn = samples.iter().copied().fold(f64::MAX, f64::min);
    (mx - mn) as i64
}

/// Güven: kaynak sayısı + kaynakların uyumu (0..1).
fn confidence_of(sources: usize, disagreement_ns: i64) -> f64 {
    if sources == 0 {
        return 0.0;
    }
    let spread = disagreement_ns.saturating_abs() as f64;
    let agree = if spread <= 50.0 {
        1.0
    } else {
        (200.0 / spread).clamp(0.0, 1.0)
    };
    ((sources as f64 / 3.0) * 0.6 + agree * 0.4).clamp(0.0, 1.0)
}

/// Anomali skoru: MAD z + CUSUM birleşimi, 0..1.
fn anomaly_of(z: f64, cusum: CusumState) -> f64 {
    let za = (z.abs() / 12.0).clamp(0.0, 1.0);
    let ca = match cusum {
        CusumState::Ok => 0.0,
        _ => 0.6,
    };
    za.max(ca)
}

/// Birden çok bağımsız offset ölçümünü birleştir: medyan + yayılım -> güven.
fn fuse_offset(samples: &[f64]) -> (i64, i64) {
    let mut s = samples.to_vec();
    s.sort_by(f64::total_cmp);
    let (Some(&lo), Some(&med), Some(&hi)) = (s.first(), s.get(s.len() / 2), s.last()) else {
        return (0, i64::MAX);
    };
    let spread = hi - lo;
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
fn gm_class_score(class: u8, identity_changed: bool, quality_degraded: bool) -> f64 {
    let base: f64 = match class {
        6 => 1.0,
        7 => 0.5,                            // holdover içinde
        c if (52..187).contains(&c) => 0.25, // holdover spec dışı
        13 | 14 => 0.8,                      // application-specific
        c if c >= 187 => 0.1,
        _ => 0.3,
    };
    let cap = if identity_changed {
        0.5
    } else if quality_degraded {
        0.6
    } else {
        1.0
    };
    base.min(cap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptp4l::{CurrentDs, PortServiceStatsNp, TimeStatusNp};
    use crate::test_util::ptp_event;
    use std::time::Duration;

    fn snapshot(offset_ns: i64, ingress_ns: i64, mpd_ns: Option<f64>) -> Ptp4lSnapshot {
        Ptp4lSnapshot {
            time_status: Some(TimeStatusNp {
                master_offset_ns: offset_ns,
                ingress_time_ns: ingress_ns,
                ..Default::default()
            }),
            current: mpd_ns.map(|m| CurrentDs {
                mean_path_delay_ns: m,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn tick(e: &mut HealthEngine, s: &Ptp4lSnapshot, now: Instant) -> (FusedOutput, Inputs) {
        e.tick(TickInput {
            tier0: Some(s),
            tier2: None,
            hw_t2_offset_ns: None,
            pdv_ns: None,
            rtp_degraded: false,
            now,
        })
    }

    #[test]
    fn path_delay_not_flagged_when_current_missing() {
        let mut e = HealthEngine::new(1_000);
        let t0 = Instant::now();
        for i in 0..400 {
            let now = t0 + Duration::from_millis(500 * i as u64);
            tick(&mut e, &snapshot(10, i, Some(18_000.0)), now);
        }
        let (out, inputs) = tick(
            &mut e,
            &snapshot(10, 400, None),
            t0 + Duration::from_secs(201),
        );
        assert!(!inputs.path_delay_anomaly);
        assert_eq!(out.sub.asymmetry, 1.0);
    }

    #[test]
    fn repeated_snapshot_not_fresh() {
        let mut e = HealthEngine::new(1_000);
        let now = Instant::now();
        let s = snapshot(10, 1, Some(18_000.0));
        assert!(tick(&mut e, &s, now).0.fresh);
        assert!(!tick(&mut e, &s, now + Duration::from_millis(500)).0.fresh);
    }

    #[test]
    fn hardware_t2_offset_alone_is_fresh() {
        let mut e = HealthEngine::new(1_000);
        let (out, _) = e.tick(TickInput {
            tier0: None,
            tier2: None,
            hw_t2_offset_ns: Some(5),
            pdv_ns: None,
            rtp_degraded: false,
            now: Instant::now(),
        });
        assert!(out.fresh);
    }

    #[test]
    fn cusum_not_double_counted() {
        let now = Instant::now();
        let mut repeated = HealthEngine::new(1_000);
        let s = snapshot(300, 1, None);
        let mut last = tick(&mut repeated, &s, now).0;
        for _ in 0..9 {
            last = tick(&mut repeated, &s, now).0;
        }
        assert!(last.anomaly_score < 0.6);

        let mut fresh = HealthEngine::new(1_000);
        for i in 0..10 {
            last = tick(&mut fresh, &snapshot(300, i, None), now).0;
        }
        assert!(last.anomaly_score >= 0.6);
        // Tekrar eden örnekte son CUSUM durumu korunur.
        assert!(
            tick(&mut fresh, &snapshot(300, 9, None), now)
                .0
                .anomaly_score
                >= 0.6
        );
    }

    fn announce(seq: u16, flags: u16) -> GcPtpEvent {
        let mut ev = ptp_event(GC_PTP_ANNOUNCE, seq);
        ev.gm_identity = 7;
        ev.flag_field = flags;
        ev
    }

    #[test]
    fn traceability_loss_signalled() {
        let mut e = HealthEngine::new(1_000);
        e.on_ptp_event(&announce(1, 0x0010));
        let s = snapshot(10, 1, None);
        let (out, inputs) = tick(&mut e, &s, Instant::now());
        assert!(!inputs.gm_quality_degraded);
        assert_eq!(out.sub.gm_stability, 1.0);

        e.on_ptp_event(&announce(2, 0));
        let (out, inputs) = tick(&mut e, &s, Instant::now());
        assert!(inputs.gm_quality_degraded);
        assert_eq!(out.sub.gm_stability, 0.6);
    }

    fn service(announce: u64, sync: u64) -> Ptp4lSnapshot {
        Ptp4lSnapshot {
            service_stats: Some(PortServiceStatsNp {
                announce_timeout: announce,
                sync_timeout: sync,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn ptp4l_timeout_counter_increase_is_held_then_expires() {
        let mut e = HealthEngine::new(1_000);
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        // İlk gözlem yalnız taban: sayaç büyük olsa da zaman aşımı sayılmaz.
        assert!(!tick(&mut e, &service(3, 4), at(0)).1.ptp_timeout);
        assert!(tick(&mut e, &service(3, 5), at(1)).1.ptp_timeout);
        assert!(tick(&mut e, &service(3, 5), at(11)).1.ptp_timeout);
        assert!(!tick(&mut e, &service(3, 5), at(12)).1.ptp_timeout);
        assert!(tick(&mut e, &service(4, 5), at(13)).1.ptp_timeout);
    }

    #[test]
    fn ptp4l_counter_reset_is_not_a_timeout() {
        let mut e = HealthEngine::new(1_000);
        let now = Instant::now();
        tick(&mut e, &service(7, 9), now);
        assert!(!tick(&mut e, &service(0, 0), now).1.ptp_timeout);
        assert!(!tick(&mut e, &Ptp4lSnapshot::default(), now).1.ptp_timeout);
        assert!(tick(&mut e, &service(1, 0), now).1.ptp_timeout);
    }

    #[test]
    fn empty_offset_fusion_has_unbounded_uncertainty() {
        assert_eq!(fuse_offset(&[]), (0, i64::MAX));
        assert_eq!(fuse_offset(&[30.0, 10.0, 20.0]), (20, 30));
    }
}
