//! Bakım pencereleri (UTC). Pencere, bir olayın etkilediği HER node/bacağı
//! kapsıyorsa olay bastırılır. İstatistiksel mevsimsellik modeli yoktur:
//! yalnız planlı haftalık veya tek seferlik aralıklar.

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;

use crate::config::Topology;

const DAY_S: i64 = 86_400;
const MINUTES_PER_DAY: u32 = 24 * 60;
const WEEKDAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

#[derive(Debug, Clone, Deserialize)]
pub struct WeeklyCfg {
    /// mon..sun (UTC günü).
    pub days: Vec<String>,
    /// "HH:MM"
    pub start: String,
    /// "HH:MM"; "24:00" gün sonu.
    pub end: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MaintenanceCfg {
    pub name: String,
    /// Switch id'leri, node id'leri veya "*".
    pub scope: Vec<String>,
    #[serde(default)]
    pub weekly: Option<WeeklyCfg>,
    /// Tek seferlik pencere: "YYYY-MM-DDTHH:MM:SSZ".
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
}

#[derive(Debug, Clone)]
enum Span {
    Weekly {
        days: [bool; 7],
        start: u32,
        end: u32,
    },
    Once {
        from: i64,
        to: i64,
    },
}

#[derive(Debug, Clone)]
pub struct Window {
    name: String,
    scope: Vec<String>,
    span: Span,
}

/// Proleptik Gregoryen tarihten 1970-01-01'e göre gün sayısı (H. Hinnant).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(year: i64, month: i64) -> i64 {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    match month {
        2 => 28 + i64::from(leap),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `text[at..at+len]` yalnız rakamlardan oluşuyorsa değeri.
fn digits(text: &str, at: usize, len: usize) -> Result<i64> {
    let part = text.get(at..at + len).context("zaman biçimi geçersiz")?;
    ensure!(
        part.bytes().all(|b| b.is_ascii_digit()),
        "zaman biçimi geçersiz"
    );
    Ok(part.parse()?)
}

/// Yalnız `YYYY-MM-DDTHH:MM:SSZ` biçimini kabul eder; Unix saniyesi döndürür.
pub fn parse_rfc3339_utc(s: &str) -> Result<i64> {
    let separators = [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'Z'),
    ];
    let shape = s.len() == 20
        && separators
            .iter()
            .all(|(i, c)| s.as_bytes().get(*i) == Some(c));
    ensure!(shape, "zaman YYYY-MM-DDTHH:MM:SSZ biçiminde olmalı: {s}");
    let (year, month, day) = (digits(s, 0, 4)?, digits(s, 5, 2)?, digits(s, 8, 2)?);
    let (hour, min, sec) = (digits(s, 11, 2)?, digits(s, 14, 2)?, digits(s, 17, 2)?);
    ensure!(
        (1..=12).contains(&month)
            && (1..=days_in_month(year, month)).contains(&day)
            && hour < 24
            && min < 60
            && sec < 60,
        "tarih/saat aralık dışı: {s}"
    );
    Ok(days_from_civil(year, month, day) * DAY_S + hour * 3600 + min * 60 + sec)
}

/// "HH:MM" → gün içi dakika ("24:00" = 1440).
fn minute_of_day(s: &str) -> Result<u32> {
    ensure!(
        s.len() == 5 && s.as_bytes().get(2) == Some(&b':'),
        "saat HH:MM biçiminde olmalı: {s}"
    );
    let (hour, min) = (digits(s, 0, 2)?, digits(s, 3, 2)?);
    let total = u32::try_from(hour * 60 + min)?;
    ensure!(
        min < 60 && total <= MINUTES_PER_DAY,
        "saat aralık dışı: {s}"
    );
    Ok(total)
}

fn weekly_span(w: &WeeklyCfg) -> Result<Span> {
    ensure!(!w.days.is_empty(), "weekly.days boş olamaz");
    let mut days = [false; 7];
    for day in &w.days {
        let i = WEEKDAYS
            .iter()
            .position(|d| d == day)
            .with_context(|| format!("bilinmeyen gün: {day} (mon..sun)"))?;
        if let Some(slot) = days.get_mut(i) {
            *slot = true;
        }
    }
    let (start, end) = (minute_of_day(&w.start)?, minute_of_day(&w.end)?);
    ensure!(
        start < end,
        "weekly.start < end olmalı; gece yarısını aşan aralık için iki ayrı pencere yazın \
         (ör. 23:00-24:00 ve ertesi gün 00:00-01:00)"
    );
    Ok(Span::Weekly { days, start, end })
}

fn span(cfg: &MaintenanceCfg) -> Result<Span> {
    match (&cfg.weekly, &cfg.from, &cfg.to) {
        (Some(w), None, None) => weekly_span(w),
        (None, Some(from), Some(to)) => {
            let (from, to) = (parse_rfc3339_utc(from)?, parse_rfc3339_utc(to)?);
            ensure!(from < to, "from < to olmalı");
            Ok(Span::Once { from, to })
        }
        _ => bail!("ya `weekly` ya da `from` + `to` verilmeli (ikisi birden değil)"),
    }
}

impl Window {
    pub fn from_cfg(cfg: &MaintenanceCfg) -> Result<Self> {
        ensure!(!cfg.name.is_empty(), "maintenance.name boş olamaz");
        ensure!(
            !cfg.scope.is_empty(),
            "maintenance.scope boş olamaz: {}",
            cfg.name
        );
        Ok(Self {
            name: cfg.name.clone(),
            scope: cfg.scope.clone(),
            span: span(cfg).with_context(|| format!("bakım penceresi: {}", cfg.name))?,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Başlangıç dahil, bitiş hariç.
    pub fn active(&self, unix_s: i64) -> bool {
        match &self.span {
            Span::Once { from, to } => (*from..*to).contains(&unix_s),
            Span::Weekly { days, start, end } => {
                // 1970-01-01 perşembeydi; Pazartesi = 0.
                let weekday = (unix_s.div_euclid(DAY_S) + 3).rem_euclid(7);
                let minute = unix_s.rem_euclid(DAY_S) / 60;
                let on = usize::try_from(weekday)
                    .ok()
                    .and_then(|d| days.get(d))
                    .is_some_and(|d| *d);
                on && (i64::from(*start)..i64::from(*end)).contains(&minute)
            }
        }
    }

    /// Kapsamda "*", node id'si veya node'un bağlı olduğu yoldaki bir switch var mı.
    pub fn covers(&self, topology: &Topology, node: &str, leg: &str) -> bool {
        let has = |id: &str| self.scope.iter().any(|s| s == "*" || s == id);
        has(node)
            || topology
                .switch_of(node, leg)
                .is_some_and(|sw| topology.path_to_root(sw).iter().any(|s| has(s)))
    }
}
