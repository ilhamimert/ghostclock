//! Kayan pencereli yeniden kalibrasyon: öneri dosyası, isteğe bağlı eşik
//! uygulama ve histogramın kalıcılığı.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ghostclock_core::config::{RecalibrationCfg, Thresholds};
use ghostclock_core::pipeline::LegPipeline;
use ghostclock_core::rolling::{bounded_thresholds, RollingQuantile};
use tracing::{info, warn};

use crate::agent::Agent;

const PROPOSAL_FILE: &str = "recalibration-proposal.toml";

fn state_path(dir: &Path, iface: &str) -> PathBuf {
    dir.join(format!("rolling-{iface}.json"))
}

/// Kayıtlı histogramı yükle. Bozuk ya da saatle çelişen dosya silinmez: kenara
/// kopyalanır ve boş histogramla başlanır.
pub fn load_rolling(dir: &Path, iface: &str, window_days: u32, now_ms: u64) -> RollingQuantile {
    let path = state_path(dir, iface);
    let empty = || RollingQuantile::new(window_days);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return empty(),
        Err(e) => {
            warn!("kayan dağılım okunamadı ({}): {e}", path.display());
            return empty();
        }
    };
    let reason = match RollingQuantile::from_json(&text, window_days) {
        Ok(r) if r.fits_clock((now_ms / 1000) as i64) => return r,
        Ok(_) => "duvar saatiyle çelişiyor (saat sıçraması veya uzun kesinti)".to_owned(),
        Err(e) => format!("bozuk: {e:#}"),
    };
    let aside = dir.join(format!("rolling-{iface}.stale-{now_ms}.json"));
    match std::fs::copy(&path, &aside) {
        Ok(_) => warn!(
            "kayan dağılım {reason}; kopyası {} dosyasında, boş başlanıyor",
            aside.display()
        ),
        Err(e) => warn!("kayan dağılım {reason}; kenara kopyalanamadı: {e}"),
    }
    empty()
}

/// Geçici dosyaya yazıp yeniden adlandırır; yarım dosya kalmaz.
fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).with_context(|| format!("yazılamadı: {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("taşınamadı: {}", path.display()))
}

pub fn save_rolling(agent: &Agent, dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("durum dizini oluşturulamadı: {}", dir.display()))?;
    for lane in &agent.lanes {
        if let Some(r) = &lane.rolling {
            write_atomic(&state_path(dir, &lane.pipeline.iface), &r.to_json()?)?;
        }
    }
    Ok(())
}

/// Bir bacak için öneri bloğu; `apply` açıksa eşikleri güvenli bant içinde uygular.
fn recalibrate_lane(
    pipeline: &mut LegPipeline,
    rolling: &RollingQuantile,
    cfg: &RecalibrationCfg,
    configured: &Thresholds,
) -> String {
    let head = format!("\n[[lane]]\niface = {:?}\n", pipeline.iface);
    let Some(p) = rolling.propose(configured.degraded_offset_ns, cfg.k, cfg.min_samples) else {
        return format!(
            "{head}samples = {}\n# yetersiz ölçüm (min_samples = {}): eşik önerilmedi\n",
            rolling.count(),
            cfg.min_samples
        );
    };
    let (s, d, c) = bounded_thresholds(&p, configured, cfg.max_raise_factor);
    if cfg.apply {
        let old = pipeline.thresholds().degraded_offset_ns;
        info!(
            "yeniden kalibrasyon ({}): örnek={} p99.9={}ns degraded {old} -> {d}ns \
             (suspect={s} critical={c})",
            pipeline.iface, p.samples, p.p999_abs_offset_ns
        );
        pipeline.set_offset_thresholds(s, d, c);
    }
    format!(
        "{head}samples = {}\np999_abs_offset_ns = {}\n\
         suspect_offset_ns = {}\ndegraded_offset_ns = {}\ncritical_offset_ns = {}\n\
         # güvenli banda sıkıştırılmış hali (apply açıkken uygulanan)\n\
         bounded_suspect_offset_ns = {s}\nbounded_degraded_offset_ns = {d}\n\
         bounded_critical_offset_ns = {c}\n",
        p.samples,
        p.p999_abs_offset_ns,
        p.suspect_offset_ns,
        p.degraded_offset_ns,
        p.critical_offset_ns
    )
}

/// Öneri dosyasını yazar ve histogramları kaydeder.
pub fn run_recalibration(
    agent: &mut Agent,
    cfg: &RecalibrationCfg,
    configured: &Thresholds,
    now_ms: u64,
) -> Result<()> {
    let mut out = format!(
        "# GhostClock yeniden kalibrasyon önerisi\nts_unix_ms = {now_ms}\napply = {}\n",
        cfg.apply
    );
    for lane in &mut agent.lanes {
        if let Some(rolling) = &lane.rolling {
            out.push_str(&recalibrate_lane(
                &mut lane.pipeline,
                rolling,
                cfg,
                configured,
            ));
        }
    }
    save_rolling(agent, &cfg.state_dir)?;
    write_atomic(&cfg.state_dir.join(PROPOSAL_FILE), &out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostclock_core::config::{EssenceLimits, Leg};

    const NOW_MS: u64 = 1_800_000_000_000;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("gc-recal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn filled(v: u64) -> RollingQuantile {
        let mut r = RollingQuantile::new(30);
        for _ in 0..100 {
            r.push(v, (NOW_MS / 1000) as i64);
        }
        r
    }

    fn pipeline() -> LegPipeline {
        LegPipeline::new(
            "eth0",
            Leg::A,
            Thresholds::default(),
            EssenceLimits::default(),
        )
    }

    fn cfg(apply: bool, min_samples: u64) -> RecalibrationCfg {
        RecalibrationCfg {
            apply,
            min_samples,
            ..Default::default()
        }
    }

    #[test]
    fn thresholds_change_only_with_apply_and_enough_samples() {
        let c = Thresholds::default();
        let mut p = pipeline();
        let text = recalibrate_lane(&mut p, &filled(1_000_000), &cfg(false, 100), &c);
        assert!(text.contains("bounded_degraded_offset_ns = 2000"), "{text}");
        assert_eq!(p.thresholds().degraded_offset_ns, 1_000);
        let text = recalibrate_lane(&mut p, &filled(1_000_000), &cfg(true, 101), &c);
        assert!(text.contains("yetersiz"));
        assert_eq!(p.thresholds().degraded_offset_ns, 1_000);
        recalibrate_lane(&mut p, &filled(1_000_000), &cfg(true, 100), &c);
        assert_eq!(p.thresholds().degraded_offset_ns, 2_000);
    }

    #[test]
    fn saved_state_is_loaded_and_bad_state_is_set_aside() {
        let d = dir("load");
        assert_eq!(load_rolling(&d, "eth0", 30, NOW_MS).count(), 0);
        write_atomic(&state_path(&d, "eth0"), &filled(5).to_json().unwrap()).unwrap();
        assert_eq!(load_rolling(&d, "eth0", 30, NOW_MS).count(), 100);
        // Saat 400 gün ileride: veri histograma alınmaz ama diskte korunur.
        let later = NOW_MS + 400 * 86_400_000;
        assert_eq!(load_rolling(&d, "eth0", 30, later).count(), 0);
        let aside = d.join(format!("rolling-eth0.stale-{later}.json"));
        assert!(std::fs::read_to_string(aside).unwrap().contains("counts"));
        std::fs::write(state_path(&d, "eth0"), "{bozuk").unwrap();
        assert_eq!(load_rolling(&d, "eth0", 30, NOW_MS).count(), 0);
        assert!(d.join(format!("rolling-eth0.stale-{NOW_MS}.json")).exists());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
