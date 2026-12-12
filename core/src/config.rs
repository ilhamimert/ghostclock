//! TOML yapılandırma. Örnek: `deploy/ghostclock.toml`.
//!
//! Eşik değerleri TASARIM BAŞLANGICIDIR (mimari §7). Baseline sonrası
//! `thresholds` bloğu kalibrasyonla güncellenir.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct Config {
    pub node_id: String,
    /// İzlenecek arayüzler; leg eşlemesi ile.
    pub interfaces: Vec<IfaceCfg>,
    /// İzlenecek PTP domain'leri (ST 2059-2 varsayılan 127).
    #[serde(default = "default_domains")]
    pub ptp_domains: Vec<u8>,
    /// RTP media multicast grupları -> essence/leg.
    #[serde(default)]
    pub media_groups: Vec<MediaGroupCfg>,
    #[serde(default)]
    pub ptp4l: Ptp4lCfg,
    #[serde(default)]
    pub thresholds: Thresholds,
    #[serde(default)]
    pub export: ExportCfg,
    /// Essence-sınıfı bazlı eşikler (mimari §5.5) — ses videodan dar.
    #[serde(default)]
    pub essence_limits: EssenceLimits,
    /// L1 varsayılan: sadece gözlem. Advisory/automation ayrı kapılar (mimari §0.5).
    #[serde(default)]
    pub mode: Mode,
}

#[derive(Debug, Deserialize, Clone)]
pub struct IfaceCfg {
    pub name: String,
    /// "A" | "B" | "unknown"
    #[serde(default)]
    pub leg: Leg,
    /// XDP-metadata rx timestamp dene (destekli sürücü); yoksa userspace SO_TIMESTAMPING.
    #[serde(default)]
    pub try_xdp_metadata: bool,
    /// Bu bacağın Tier 0 ptp4l UDS'i. İlk arayüzde boşsa `[ptp4l].uds_ro`.
    #[serde(default)]
    pub uds_ro: Option<String>,
}

#[derive(Debug, Deserialize, serde::Serialize, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Leg {
    A,
    B,
    #[default]
    Unknown,
}

impl Leg {
    pub fn as_abi(self) -> u8 {
        match self {
            Leg::A => crate::abi::GC_LEG_A,
            Leg::B => crate::abi::GC_LEG_B,
            Leg::Unknown => crate::abi::GC_LEG_UNKNOWN,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct MediaGroupCfg {
    pub group: Ipv4Addr,
    /// "video" | "audio" | "anc"
    pub essence: Essence,
    #[serde(default)]
    pub leg: Leg,
}

#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Essence {
    Video,
    Audio,
    Anc,
}

impl Essence {
    pub fn as_abi(self) -> u8 {
        match self {
            Essence::Video => crate::abi::GC_ESS_VIDEO,
            Essence::Audio => crate::abi::GC_ESS_AUDIO,
            Essence::Anc => crate::abi::GC_ESS_ANC,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct Ptp4lCfg {
    /// Üretim ptp4l salt-okunur UDS (Tier 0).
    #[serde(default = "default_uds_ro")]
    pub uds_ro: String,
    /// Tier 2 monitor-only instance UDS (boşsa Tier 2 kapalı).
    #[serde(default)]
    pub monitor_uds: Option<String>,
    #[serde(default = "default_poll_hz")]
    pub poll_hz: f64,
}

impl Default for Ptp4lCfg {
    fn default() -> Self {
        Self {
            uds_ro: default_uds_ro(),
            monitor_uds: None,
            poll_hz: default_poll_hz(),
        }
    }
}

/// Eşikler — ns cinsinden. `k` yüzdelik çarpanı (mimari §7.2).
#[derive(Debug, Deserialize, Clone)]
#[serde(default)]
pub struct Thresholds {
    pub suspect_offset_ns: i64,
    pub degraded_offset_ns: i64,
    pub critical_offset_ns: i64,
    /// SUSPECT için ardışık örnek sayısı.
    pub suspect_consecutive: u32,
    /// DEGRADED için koşulun sürekli kalması (ms).
    pub degraded_hold_ms: u64,
    /// Tier'lar arası kabul edilebilir maks. ayrışma (ns) — aşılırsa "ölçüm güvenilmez".
    pub tier_disagree_ns: i64,
    /// ST 2022-7 merger buffer derinliği (ns) — operatör girdisi.
    pub st2022_7_buffer_ns: i64,
    pub st2022_7_guard_ns: i64,
    /// Failback histerezisi (ms).
    pub failback_hold_ms: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        // mimari §8 tasarım örneği — SAHADA KALİBRE EDİLECEK.
        Self {
            suspect_offset_ns: 500,
            degraded_offset_ns: 1_000,
            critical_offset_ns: 2_000,
            suspect_consecutive: 5,
            degraded_hold_ms: 100,
            tier_disagree_ns: 200,
            st2022_7_buffer_ns: 10_000,
            st2022_7_guard_ns: 2_000,
            failback_hold_ms: 30_000,
        }
    }
}

#[derive(Debug, Deserialize, Clone, Copy)]
pub struct EssenceLimit {
    /// Pencere p99.9 PDV üst sınırı (ns).
    pub max_pdv_ns: u64,
    /// Pencere başına tolere edilen kayıp paket.
    pub max_lost: u32,
}

/// Tasarım başlangıcı değerleri — sahada kalibre edilir.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(default)]
pub struct EssenceLimits {
    pub video: EssenceLimit,
    pub audio: EssenceLimit,
    pub anc: EssenceLimit,
}

impl Default for EssenceLimits {
    fn default() -> Self {
        let limit = |max_pdv_ns| EssenceLimit {
            max_pdv_ns,
            max_lost: 0,
        };
        Self {
            video: limit(500_000),
            audio: limit(250_000),
            anc: limit(1_000_000),
        }
    }
}

impl EssenceLimits {
    pub fn for_essence(&self, abi: u8) -> EssenceLimit {
        match abi {
            crate::abi::GC_ESS_AUDIO => self.audio,
            crate::abi::GC_ESS_ANC => self.anc,
            _ => self.video,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ExportCfg {
    #[serde(default = "default_metrics_addr")]
    pub prometheus_listen: String,
    /// L2 korelasyon (mimari §10). Yalnız `mode = "advisory"` iken gönderilir.
    #[serde(default)]
    pub l2: Option<L2Cfg>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct L2Cfg {
    /// "host:port"
    pub endpoint: String,
    /// Sunucu sertifikasında aranacak ad.
    pub server_name: String,
    pub ca: std::path::PathBuf,
    pub cert: std::path::PathBuf,
    pub key: std::path::PathBuf,
}

impl Default for ExportCfg {
    fn default() -> Self {
        Self {
            prometheus_listen: default_metrics_addr(),
            l2: None,
        }
    }
}

#[derive(Debug, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Sadece ölç + export. Karar yok. (MVP / shadow.)
    #[default]
    Observe,
    /// Alarm üret; aksiyon önerisi L2/L3'e.
    Advisory,
}

fn default_domains() -> Vec<u8> {
    vec![127]
}
fn default_uds_ro() -> String {
    "/var/run/ptp4lro".into()
}
fn default_poll_hz() -> f64 {
    1.0
}
fn default_metrics_addr() -> String {
    "127.0.0.1:9975".into()
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        Self::parse(&std::fs::read_to_string(path)?)
    }

    /// TOML'u ayrıştır ve doğrula.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let cfg: Self = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> anyhow::Result<()> {
        use anyhow::ensure;
        ensure!(!self.node_id.is_empty(), "node_id boş olamaz");
        ensure!(
            !self.interfaces.is_empty(),
            "en az bir [[interfaces]] gerekir"
        );
        ensure!(!self.ptp_domains.is_empty(), "ptp_domains boş olamaz");
        let mut names: Vec<&str> = self.interfaces.iter().map(|i| i.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        ensure!(names.len() == self.interfaces.len(), "arayüz adı tekrarlı");
        let t = &self.thresholds;
        ensure!(
            0 < t.suspect_offset_ns
                && t.suspect_offset_ns <= t.degraded_offset_ns
                && t.degraded_offset_ns <= t.critical_offset_ns,
            "eşik sırası: 0 < suspect <= degraded <= critical olmalı"
        );
        ensure!(
            t.st2022_7_guard_ns < t.st2022_7_buffer_ns,
            "st2022_7_guard_ns, buffer'dan küçük olmalı"
        );
        ensure!(self.ptp4l.poll_hz > 0.0, "poll_hz pozitif olmalı");
        Ok(())
    }

    /// eBPF `cfg_groups` map'ine yazılacak: be32 grup -> (essence, leg).
    pub fn group_map(&self) -> BTreeMap<u32, (u8, u8)> {
        self.media_groups
            .iter()
            .map(|g| {
                let be = u32::from_ne_bytes(g.group.octets());
                (be, (g.essence.as_abi(), g.leg.as_abi()))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = "node_id = \"n\"\n[[interfaces]]\nname = \"eth0\"\n";

    #[test]
    fn minimal_config_gets_defaults() {
        let c = Config::parse(MINIMAL).unwrap();
        assert_eq!(c.ptp_domains, vec![127]);
        assert!(c.essence_limits.audio.max_pdv_ns < c.essence_limits.video.max_pdv_ns);
    }

    #[test]
    fn partial_threshold_block_keeps_other_defaults() {
        let c =
            Config::parse(&format!("{MINIMAL}[thresholds]\nsuspect_offset_ns = 100\n")).unwrap();
        assert_eq!(c.thresholds.critical_offset_ns, 2_000);
    }

    #[test]
    fn rejects_inverted_thresholds() {
        let text = format!("{MINIMAL}[thresholds]\nsuspect_offset_ns = 9000\n");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn rejects_missing_interfaces() {
        assert!(Config::parse("node_id = \"n\"\ninterfaces = []\n").is_err());
    }

    #[test]
    fn example_config_is_valid() {
        Config::parse(include_str!("../../deploy/ghostclock.toml")).unwrap();
    }
}
