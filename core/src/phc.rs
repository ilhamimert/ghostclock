//! PHC ↔ CLOCK_REALTIME farkının hesabı (phc2sys izleme). Saat okuma
//! (`clock_gettime`) Linux'a özgüdür ve `daemon`'dadır; burada yalnız matematik.

/// PHC okuması, iki CLOCK_REALTIME okuması arasına sıkıştırılmış.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhcReading {
    pub sys_before_ns: i64,
    pub phc_ns: i64,
    pub sys_after_ns: i64,
}

/// En dar aralıklı okumadan `(phc − sys, gecikme)`. Sistem saatinin geri
/// gittiği okumalar atlanır; kullanılabilir okuma yoksa `None`.
pub fn best_offset(r: &[PhcReading]) -> Option<(i64, i64)> {
    r.iter()
        .filter(|x| x.sys_after_ns >= x.sys_before_ns)
        .map(|x| (x, x.sys_after_ns.saturating_sub(x.sys_before_ns)))
        .min_by_key(|&(_, delay)| delay)
        .map(|(x, delay)| {
            let midpoint = x.sys_before_ns.saturating_add(delay / 2);
            (x.phc_ns.saturating_sub(midpoint), delay)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(sys_before_ns: i64, phc_ns: i64, sys_after_ns: i64) -> PhcReading {
        PhcReading {
            sys_before_ns,
            phc_ns,
            sys_after_ns,
        }
    }

    #[test]
    fn picks_the_tightest_bracket() {
        let readings = [r(0, 900, 100), r(200, 1_215, 210), r(300, 5_000, 380)];
        assert_eq!(best_offset(&readings), Some((1_010, 10)));
    }

    #[test]
    fn skips_readings_where_the_system_clock_went_backwards() {
        let readings = [r(100, 7, 50), r(200, 260, 220)];
        assert_eq!(best_offset(&readings), Some((50, 20)));
    }

    #[test]
    fn nothing_usable_gives_none() {
        assert_eq!(best_offset(&[]), None);
        assert_eq!(best_offset(&[r(10, 1, 9)]), None);
    }
}
