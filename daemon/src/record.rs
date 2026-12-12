//! Ham örnek kaydı ve duvar saati koruması.
//!
//! Silme/pencere işlemleri duvar saatine dayanır; saat sıçradığında
//! (bkz `clock_guard`) eski dosyalar silinmez ve histogramdan gün atılmaz.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ghostclock_core::clock_guard::ClockGuard;
use ghostclock_core::config::StorageCfg;
use ghostclock_core::sample_log::{Sample, SampleLog};
use tracing::{info, warn};

const FLUSH_PERIOD: Duration = Duration::from_secs(5);
const ERROR_LOG_PERIOD: Duration = Duration::from_secs(60);

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub struct Recorder {
    storage: Option<SampleLog>,
    /// RTP pencereleri de yazılsın mı.
    pub rtp: bool,
    guard: ClockGuard,
    /// Açılışta saat ile mevcut dosyalar çelişti: bu süreç hiç silmez.
    stale_start: bool,
    jumped: bool,
    last_flush: Instant,
    last_error_log: Option<Instant>,
    errors: u64,
}

impl Recorder {
    pub fn open(cfg: &StorageCfg, now_ms: u64, now: Instant) -> Result<Self> {
        let mut storage = None;
        let mut stale_start = false;
        if cfg.enabled {
            let log = SampleLog::open(&cfg.dir, cfg.retention_hours)?;
            stale_start = log
                .would_discard_all(now_ms)
                .context("örnek dizini denetlenemedi")?;
            if stale_start {
                warn!(
                    "saklama süresi mevcut TÜM örnek dosyalarını silecekti (saat sıçraması veya \
                     uzun kesinti): bu çalışmada eski dosya silinmeyecek"
                );
            }
            storage = Some(log);
        }
        Ok(Self {
            storage,
            rtp: cfg.rtp,
            guard: ClockGuard::new(now_ms, now),
            stale_start,
            jumped: false,
            last_flush: now,
            last_error_log: None,
            errors: 0,
        })
    }

    /// Duvar saati monotonik saatle uyumlu mu? Geçişlerde bir kez loglar.
    pub fn clock_trusted(&mut self, now_ms: u64, now: Instant) -> bool {
        let trusted = self.guard.trusted(now_ms, now);
        if trusted == self.jumped {
            self.jumped = !trusted;
            let skew = self.guard.skew_ms(now_ms, now);
            if trusted {
                info!("duvar saati yeniden tutarlı: silme/pencere işlemleri sürüyor");
            } else {
                warn!(
                    "duvar saati {skew} ms sıçradı: örnek dosyası silme ve histogram \
                     penceresi durduruldu"
                );
            }
        }
        trusted
    }

    /// Kayıt kapalıysa hiçbir şey yapmaz. Hata ajanı durdurmaz.
    pub fn write(&mut self, ts_unix_ms: u64, sample: &Sample) {
        let now = Instant::now();
        let hold = self.stale_start || !self.clock_trusted(ts_unix_ms, now);
        let Some(log) = self.storage.as_mut() else {
            return;
        };
        log.set_prune_hold(hold);
        if let Err(e) = log.append(ts_unix_ms, sample) {
            self.report(&e, now);
        }
    }

    pub fn flush_if_due(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_flush) >= FLUSH_PERIOD {
            self.last_flush = now;
            self.flush();
        }
    }

    pub fn flush(&mut self) {
        if let Some(Err(e)) = self.storage.as_mut().map(SampleLog::flush) {
            self.report(&e, Instant::now());
        }
    }

    /// Kayıt açıksa toplam yazma hatası sayısı.
    pub fn write_errors(&self) -> Option<u64> {
        self.storage.as_ref().map(|_| self.errors)
    }

    fn report(&mut self, e: &anyhow::Error, now: Instant) {
        self.errors = self.errors.saturating_add(1);
        let quiet = self
            .last_error_log
            .is_some_and(|t| now.saturating_duration_since(t) < ERROR_LOG_PERIOD);
        if !quiet {
            self.last_error_log = Some(now);
            warn!("örnek kaydı: {e:#} (toplam hata: {})", self.errors);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostclock_core::rtp::RtpWindow;
    use ghostclock_core::sample_log::{file_name, RtpStreamSample};
    use std::path::{Path, PathBuf};

    const HOUR_MS: u64 = 3_600_000;

    fn cfg(name: &str) -> StorageCfg {
        let dir = std::env::temp_dir().join(format!("gc-rec-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        StorageCfg {
            enabled: true,
            dir,
            retention_hours: 1,
            rtp: true,
        }
    }

    fn sample() -> Sample {
        let w = RtpWindow {
            ssrc: 1,
            leg: 1,
            essence: 1,
            recv: 1,
            lost: 0,
            reorder: 0,
            dup: 0,
            pdv_ns: None,
            leg_skew_ns: None,
        };
        Sample::Rtp(RtpStreamSample::from_window("n", &w, 0))
    }

    fn exists(dir: &Path, hour: i64) -> bool {
        PathBuf::from(dir).join(file_name(hour)).exists()
    }

    #[test]
    fn a_clock_jump_while_running_keeps_old_files() {
        let cfg = cfg("jump");
        let start = 1_000 * HOUR_MS;
        let mut r = Recorder::open(&cfg, start, Instant::now()).unwrap();
        r.write(start, &sample());
        r.write(start + 500 * HOUR_MS, &sample());
        r.flush();
        assert!(exists(&cfg.dir, 1_000) && exists(&cfg.dir, 1_500));
        assert_eq!(r.write_errors(), Some(0));
        std::fs::remove_dir_all(&cfg.dir).unwrap();
    }

    #[test]
    fn a_jump_before_startup_keeps_old_files() {
        let cfg = cfg("start");
        let old = 1_000 * HOUR_MS;
        let mut first = Recorder::open(&cfg, old, Instant::now()).unwrap();
        first.write(old, &sample());
        first.flush();
        let later = old + 500 * HOUR_MS;
        let mut second = Recorder::open(&cfg, later, Instant::now()).unwrap();
        second.write(later, &sample());
        second.write(later + 2 * HOUR_MS, &sample());
        assert!(exists(&cfg.dir, 1_000));
        std::fs::remove_dir_all(&cfg.dir).unwrap();
    }

    #[test]
    fn disabled_storage_writes_nothing() {
        let cfg = StorageCfg {
            enabled: false,
            ..cfg("off")
        };
        let mut r = Recorder::open(&cfg, 0, Instant::now()).unwrap();
        r.write(0, &sample());
        assert_eq!(r.write_errors(), None);
        assert!(!cfg.dir.exists());
    }
}
