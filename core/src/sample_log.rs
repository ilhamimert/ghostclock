//! Uzun süreli ham örnek kaydı: saatlik dönen JSONL dosyaları.
//!
//! Dosya adı `samples-YYYYMMDDTHH.jsonl` (UTC). Saklama süresi dolan dosyalar
//! dönüşte silinir; bu ada uymayan dosyalara dokunulmaz. Dosyalar aynı
//! zamanda bir toplayıcı (ör. OTel `filelog`) erişilemezken tampon görevi görür.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::abi::{GC_ESS_ANC, GC_ESS_AUDIO, GC_ESS_VIDEO, GC_LEG_A, GC_LEG_B};
use crate::config::Leg;
use crate::rtp::RtpWindow;
use crate::state::HealthState;

const MS_PER_HOUR: u64 = 3_600_000;
const HOURS_PER_DAY: i64 = 24;
const PREFIX: &str = "samples-";
const SUFFIX: &str = ".jsonl";

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Sample {
    Ptp(TelemetrySample),
    Rtp(RtpStreamSample),
}

/// Bir bacağın tek füzyon adımı.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TelemetrySample {
    pub ts_unix_ms: u64,
    pub node_id: String,
    pub iface: String,
    pub leg: Leg,
    pub state: HealthState,
    pub health: f64,
    pub confidence: f64,
    pub offset_ns: i64,
    pub offset_conf_ns: i64,
    pub mean_path_delay_ns: f64,
    pub sync_pdv_ns: Option<u64>,
    pub correction_field_ns: i64,
    pub tier_disagreement_ns: i64,
    /// 16 haneli onaltılık (JSON sayıları 64 biti güvenle taşımaz).
    pub gm_identity: Option<String>,
    pub gm_clock_class: Option<u8>,
}

/// Bir RTP akışının tek drenaj penceresi.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RtpStreamSample {
    pub ts_unix_ms: u64,
    pub node_id: String,
    /// "A" | "B" | "?"
    pub leg: String,
    /// video | audio | anc | unknown
    pub essence: String,
    pub ssrc: u32,
    pub recv: u32,
    pub lost: u32,
    pub reorder: u32,
    pub dup: u32,
    pub pdv_ns: Option<u64>,
    pub leg_skew_ns: Option<i64>,
}

impl RtpStreamSample {
    pub fn from_window(node_id: &str, w: &RtpWindow, ts_unix_ms: u64) -> Self {
        let leg = match w.leg {
            GC_LEG_A => "A",
            GC_LEG_B => "B",
            _ => "?",
        };
        let essence = match w.essence {
            GC_ESS_VIDEO => "video",
            GC_ESS_AUDIO => "audio",
            GC_ESS_ANC => "anc",
            _ => "unknown",
        };
        Self {
            ts_unix_ms,
            node_id: node_id.to_owned(),
            leg: leg.to_owned(),
            essence: essence.to_owned(),
            ssrc: w.ssrc,
            recv: w.recv,
            lost: w.lost,
            reorder: w.reorder,
            dup: w.dup,
            pdv_ns: w.pdv_ns,
            leg_skew_ns: w.leg_skew_ns,
        }
    }
}

/// Saatlik dönen yazıcı. `append` tamponlar; kalıcılık için `flush` çağrılır.
#[derive(Debug)]
pub struct SampleLog {
    dir: PathBuf,
    retention_hours: u64,
    /// (Unix saat numarası, açık dosya)
    current: Option<(i64, BufWriter<File>)>,
    /// Saat güvenilmezken eski dosyalar silinmez (bkz `clock_guard`).
    prune_hold: bool,
}

impl SampleLog {
    pub fn open(dir: &Path, retention_hours: u64) -> Result<Self> {
        fs::create_dir_all(dir)
            .with_context(|| format!("örnek dizini oluşturulamadı: {}", dir.display()))?;
        Ok(Self {
            dir: dir.to_owned(),
            retention_hours,
            current: None,
            prune_hold: false,
        })
    }

    pub fn set_prune_hold(&mut self, hold: bool) {
        self.prune_hold = hold;
    }

    /// Bu zamana göre saklama süresi mevcut dosyaların TÜMÜNÜ silecek mi?
    /// Ajan kapalıyken saat sıçramış olabilir; çağıran o durumda silmeyi durdurur.
    pub fn would_discard_all(&self, ts_unix_ms: u64) -> Result<bool> {
        let oldest_kept = self.oldest_kept((ts_unix_ms / MS_PER_HOUR) as i64);
        let newest = self.files()?.into_iter().map(|(hour, _)| hour).max();
        Ok(newest.is_some_and(|h| h < oldest_kept))
    }

    /// Bir satır ekler; saat değiştiyse dosyayı döndürür ve eskileri siler.
    /// Silme hatası, satır yazıldıktan SONRA bildirilir.
    pub fn append(&mut self, ts_unix_ms: u64, s: &Sample) -> Result<()> {
        let hour = (ts_unix_ms / MS_PER_HOUR) as i64;
        let mut line = serde_json::to_vec(s).context("örnek JSON'a yazılamadı")?;
        line.push(b'\n');
        let mut pruned = Ok(());
        if !matches!(&self.current, Some((h, _)) if *h == hour) {
            self.rotate(hour)?;
            if !self.prune_hold {
                pruned = self.prune(hour);
            }
        }
        let (_, file) = self.current.as_mut().context("örnek dosyası açık değil")?;
        file.write_all(&line).context("örnek yazılamadı")?;
        pruned
    }

    pub fn flush(&mut self) -> Result<()> {
        if let Some((_, file)) = self.current.as_mut() {
            file.flush().context("örnek dosyası boşaltılamadı")?;
        }
        Ok(())
    }

    /// Yeni saatin dosyasını ekleme kipinde açar (yeniden başlatma veriyi ezmez).
    fn rotate(&mut self, hour: i64) -> Result<()> {
        self.flush()?;
        self.current = None;
        let path = self.dir.join(file_name(hour));
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("örnek dosyası açılamadı: {}", path.display()))?;
        self.current = Some((hour, BufWriter::new(file)));
        Ok(())
    }

    fn prune(&self, now_hour: i64) -> Result<()> {
        let oldest_kept = self.oldest_kept(now_hour);
        for (_, path) in self.files()?.iter().filter(|(h, _)| *h < oldest_kept) {
            remove_if_present(path)?;
        }
        Ok(())
    }

    fn oldest_kept(&self, now_hour: i64) -> i64 {
        let keep = i64::try_from(self.retention_hours).unwrap_or(i64::MAX);
        now_hour.saturating_sub(keep)
    }

    /// Dizindeki örnek dosyaları: (saat numarası, yol).
    fn files(&self) -> Result<Vec<(i64, PathBuf)>> {
        let unreadable = || format!("örnek dizini okunamadı: {}", self.dir.display());
        let mut files = Vec::new();
        for entry in fs::read_dir(&self.dir).with_context(unreadable)? {
            let entry = entry.with_context(unreadable)?;
            let name = entry.file_name();
            if let Some(hour) = name.to_str().and_then(parse_file_name) {
                files.push((hour, entry.path()));
            }
        }
        Ok(files)
    }
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(e).with_context(|| format!("eski örnek dosyası silinemedi: {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// `hour_index` = unix_saniye / 3600.
pub fn file_name(hour_index: i64) -> String {
    let (y, m, d) = civil_from_days(hour_index.div_euclid(HOURS_PER_DAY));
    let h = hour_index.rem_euclid(HOURS_PER_DAY);
    format!("{PREFIX}{y:04}{m:02}{d:02}T{h:02}{SUFFIX}")
}

/// `file_name`'in tersi; ada uymayan her şey için `None`.
pub fn parse_file_name(name: &str) -> Option<i64> {
    let stamp = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    let (date, hour) = stamp.split_once('T')?;
    let digits = |s: &str, len| s.len() == len && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(date, 8) || !digits(hour, 2) {
        return None;
    }
    let y: i64 = date.get(..4)?.parse().ok()?;
    let m: u32 = date.get(4..6)?.parse().ok()?;
    let d: u32 = date.get(6..)?.parse().ok()?;
    let h: i64 = hour.parse().ok()?;
    if !(1..=12).contains(&m) || h >= HOURS_PER_DAY {
        return None;
    }
    let days = days_from_civil(y, m, d);
    // Gidiş-dönüş, 29 Şubat 2026 gibi geçersiz tarihleri eler.
    (civil_from_days(days) == (y, m, d)).then_some(days * HOURS_PER_DAY + h)
}

/// Howard Hinnant: takvim tarihi → 1970-01-01'den gün sayısı.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant: gün sayısı → (yıl, ay, gün).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{GC_ESS_AUDIO, GC_LEG_B};
    use std::fs;

    const HOUR_MS: u64 = 3_600_000;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("gc-sample-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            Self(p)
        }

        fn names(&self) -> Vec<String> {
            let mut v: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            v.sort();
            v
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample() -> Sample {
        let w = RtpWindow {
            ssrc: 7,
            leg: GC_LEG_B,
            essence: GC_ESS_AUDIO,
            recv: 10,
            lost: 1,
            reorder: 2,
            dup: 3,
            pdv_ns: Some(4),
            leg_skew_ns: None,
        };
        Sample::Rtp(RtpStreamSample::from_window("node-1", &w, 99))
    }

    fn hour_of(y: i64, m: u32, d: u32, h: i64) -> i64 {
        days_from_civil(y, m, d) * 24 + h
    }

    #[test]
    fn file_names_round_trip() {
        assert_eq!(file_name(0), "samples-19700101T00.jsonl");
        for (y, m, d, h) in [(2026, 12, 12, 15), (2000, 2, 29, 23), (2100, 3, 1, 0)] {
            let idx = hour_of(y, m, d, h);
            let name = format!("samples-{y:04}{m:02}{d:02}T{h:02}.jsonl");
            assert_eq!(file_name(idx), name);
            assert_eq!(parse_file_name(&name), Some(idx));
        }
    }

    #[test]
    fn foreign_names_are_not_parsed() {
        for bad in [
            "foo.txt",
            "samples-20261212T15.json",
            "samples-20261212T24.jsonl",
            "samples-20261312T01.jsonl",
            "samples-20260229T01.jsonl",
            "samples-2026121T015.jsonl",
            "samples-+0261212T15.jsonl",
            "samples-2026121ÇT5.jsonl",
        ] {
            assert_eq!(parse_file_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn rtp_sample_names_leg_and_essence() {
        let v = serde_json::to_value(sample()).unwrap();
        assert_eq!(v["kind"], "rtp");
        assert_eq!((&v["leg"], &v["essence"]), (&"B".into(), &"audio".into()));
        assert_eq!(
            (v["ssrc"].as_u64(), v["ts_unix_ms"].as_u64()),
            (Some(7), Some(99))
        );
        assert!(v["leg_skew_ns"].is_null());
    }

    #[test]
    fn appended_lines_parse_back() {
        let dir = TempDir::new("append");
        let mut log = SampleLog::open(&dir.0, 24).unwrap();
        log.append(0, &sample()).unwrap();
        log.append(1, &sample()).unwrap();
        log.flush().unwrap();
        let text = fs::read_to_string(dir.0.join(file_name(0))).unwrap();
        assert_eq!(text.lines().count(), 2);
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["node_id"], "node-1");
        }
    }

    #[test]
    fn reopening_appends_instead_of_truncating() {
        let dir = TempDir::new("reopen");
        for _ in 0..2 {
            let mut log = SampleLog::open(&dir.0, 24).unwrap();
            log.append(0, &sample()).unwrap();
            log.flush().unwrap();
        }
        let text = fs::read_to_string(dir.0.join(file_name(0))).unwrap();
        assert_eq!(text.lines().count(), 2);
    }

    #[test]
    fn prune_hold_keeps_old_files_across_a_clock_jump() {
        let dir = TempDir::new("hold");
        let mut log = SampleLog::open(&dir.0, 1).unwrap();
        log.append(10 * HOUR_MS, &sample()).unwrap();
        log.set_prune_hold(true);
        // Saat 1000 saat ileri sıçradı: eski dosya durmalı.
        log.append(1010 * HOUR_MS, &sample()).unwrap();
        assert_eq!(dir.names(), [file_name(10), file_name(1010)]);
        // Saat geri döndü, koruma kalktı: silme kaldığı yerden sürer.
        log.set_prune_hold(false);
        log.append(12 * HOUR_MS, &sample()).unwrap();
        assert_eq!(dir.names(), [file_name(12), file_name(1010)]);
    }

    #[test]
    fn detects_a_time_that_would_discard_every_stored_file() {
        let dir = TempDir::new("discard");
        let mut log = SampleLog::open(&dir.0, 24).unwrap();
        fs::write(dir.0.join("foo.txt"), "x").unwrap();
        assert!(!log.would_discard_all(1000 * HOUR_MS).unwrap());
        log.append(10 * HOUR_MS, &sample()).unwrap();
        assert!(!log.would_discard_all(34 * HOUR_MS).unwrap());
        assert!(log.would_discard_all(35 * HOUR_MS).unwrap());
    }

    #[test]
    fn rotates_hourly_and_prunes_only_its_own_old_files() {
        let dir = TempDir::new("prune");
        let mut log = SampleLog::open(&dir.0, 1).unwrap();
        fs::write(dir.0.join("foo.txt"), "kalmalı").unwrap();
        log.append(10 * HOUR_MS, &sample()).unwrap();
        log.append(11 * HOUR_MS, &sample()).unwrap();
        assert_eq!(
            dir.names(),
            ["foo.txt".into(), file_name(10), file_name(11)]
        );
        log.append(12 * HOUR_MS, &sample()).unwrap();
        assert_eq!(
            dir.names(),
            ["foo.txt".into(), file_name(11), file_name(12)]
        );
        log.flush().unwrap();
        assert!(!fs::read_to_string(dir.0.join(file_name(11)))
            .unwrap()
            .is_empty());
    }
}
