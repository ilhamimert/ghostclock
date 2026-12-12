//! PHC okuma (phc2sys izleme). Aygıt salt-okunur açılır; saat ASLA ayarlanmaz.
//! Hesap `ghostclock_core::phc`'dedir.

use std::fs::File;
use std::os::fd::{AsRawFd, RawFd};

use anyhow::{Context, Result};
use ghostclock_core::phc::{best_offset, PhcReading};

/// Bir ölçümde alınan okuma sayısı (en dar aralıklı olan seçilir).
pub const PHC_READINGS: usize = 5;
const NS_PER_SEC: i64 = 1_000_000_000;

pub struct PhcClock {
    file: File,
}

/// linux `FD_TO_CLOCKID`: açık bir PHC dosyasının dinamik saat kimliği.
fn fd_to_clockid(fd: RawFd) -> libc::clockid_t {
    ((!(fd as libc::clockid_t)) << 3) | 3
}

fn clock_ns(clock: libc::clockid_t) -> Result<i64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` geçerli ve yazılabilir bir `timespec`; çağrı yalnız onu doldurur.
    let rc = unsafe { libc::clock_gettime(clock, &mut ts) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("clock_gettime");
    }
    Ok(ts
        .tv_sec
        .saturating_mul(NS_PER_SEC)
        .saturating_add(ts.tv_nsec))
}

impl PhcClock {
    /// Aygıtı açar ve bir kez okuyarak gerçekten saat olduğunu doğrular.
    pub fn open(path: &str) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("PHC açılamadı: {path}"))?;
        let clock = Self { file };
        clock
            .read(1)
            .with_context(|| format!("PHC okunamadı: {path}"))?;
        Ok(clock)
    }

    /// `n` okumadan en iyisi: `(PHC − CLOCK_REALTIME, okuma gecikmesi)` ns.
    pub fn read(&self, n: usize) -> Result<(i64, i64)> {
        let phc = fd_to_clockid(self.file.as_raw_fd());
        let mut readings = Vec::with_capacity(n);
        for _ in 0..n {
            readings.push(PhcReading {
                sys_before_ns: clock_ns(libc::CLOCK_REALTIME)?,
                phc_ns: clock_ns(phc)?,
                sys_after_ns: clock_ns(libc::CLOCK_REALTIME)?,
            });
        }
        best_offset(&readings).context("kullanılabilir PHC okuması yok")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clockid_follows_the_kernel_macro() {
        assert_eq!(fd_to_clockid(0), -5);
        assert_eq!(fd_to_clockid(3), -29);
    }

    #[test]
    fn a_file_that_is_not_a_clock_is_rejected() {
        assert!(PhcClock::open("/dev/null").is_err());
        assert!(PhcClock::open("/nonexistent-ptp").is_err());
    }
}
