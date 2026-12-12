//! Korelasyon servisi yapılandırması (topoloji dahil). Örnek: `deploy/correlator.toml`.

use std::collections::HashSet;
use std::path::PathBuf;

use anyhow::{ensure, Context, Result};
use ghostclock_link::TlsPaths;
use serde::Deserialize;

use crate::advisor::Policy;
use crate::http::Endpoint;
use crate::maintenance::{MaintenanceCfg, Window};
use crate::notify::WebhookCfg;
use crate::otlp::OtlpCfg;

/// Kuzey yönü bildirim (opt-in; boşsa hiçbir şey gönderilmez).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct NotifyCfg {
    #[serde(default)]
    pub webhooks: Vec<WebhookCfg>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Switch {
    pub id: String,
    #[serde(default)]
    pub parent: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Node {
    pub id: String,
    /// A / B bacağının bağlı olduğu switch.
    #[serde(default)]
    pub leg_a: Option<String>,
    #[serde(default)]
    pub leg_b: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Topology {
    #[serde(default)]
    pub switches: Vec<Switch>,
    #[serde(default)]
    pub nodes: Vec<Node>,
}

#[derive(Debug, Deserialize)]
pub struct Config {
    pub listen: String,
    #[serde(default = "default_metrics")]
    pub prometheus_listen: String,
    pub tls: TlsPaths,
    #[serde(default = "default_audit")]
    pub audit_log: PathBuf,
    /// Fabric olayı göndermeye yetkili sertifika adları.
    #[serde(default)]
    pub fabric_sources: Vec<String>,
    #[serde(default)]
    pub topology: Topology,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub notify: NotifyCfg,
    #[serde(default)]
    pub otlp: Option<OtlpCfg>,
    #[serde(default)]
    pub maintenance: Vec<MaintenanceCfg>,
}

fn default_metrics() -> String {
    "127.0.0.1:9980".into()
}

fn default_audit() -> PathBuf {
    "audit.jsonl".into()
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text)?;
        cfg.topology.validate()?;
        cfg.validate_outputs()?;
        cfg.maintenance_windows()?;
        Ok(cfg)
    }

    /// URL biçimi ve https→ca kuralı (gizli dosyalar burada OKUNMAZ).
    fn validate_outputs(&self) -> Result<()> {
        let check = |url: &str, has_ca: bool| -> Result<()> {
            let endpoint = Endpoint::parse(url)?;
            ensure!(
                !endpoint.https || has_ca,
                "https uç noktası için `ca` zorunlu"
            );
            Ok(())
        };
        for w in &self.notify.webhooks {
            check(&w.url, w.ca.is_some()).with_context(|| format!("webhook '{}'", w.name))?;
        }
        if let Some(o) = &self.otlp {
            check(&o.endpoint, o.ca.is_some()).context("otlp")?;
        }
        Ok(())
    }

    pub fn maintenance_windows(&self) -> Result<Vec<Window>> {
        self.maintenance.iter().map(Window::from_cfg).collect()
    }
}

impl Topology {
    /// Node'un verilen bacağının ("B" dışında A) bağlı olduğu switch.
    pub fn switch_of(&self, node: &str, leg: &str) -> Option<&str> {
        let n = self.nodes.iter().find(|n| n.id == node)?;
        match leg {
            "B" => n.leg_b.as_deref(),
            _ => n.leg_a.as_deref(),
        }
    }

    fn validate(&self) -> Result<()> {
        let ids: HashSet<&str> = self.switches.iter().map(|s| s.id.as_str()).collect();
        ensure!(ids.len() == self.switches.len(), "switch id tekrarlı");
        for s in &self.switches {
            if let Some(p) = &s.parent {
                ensure!(ids.contains(p.as_str()), "bilinmeyen parent: {p}");
            }
            // döngü denetimi
            ensure!(
                self.path_to_root(&s.id).len() <= self.switches.len(),
                "topolojide döngü: {}",
                s.id
            );
        }
        for n in &self.nodes {
            for sw in [&n.leg_a, &n.leg_b].into_iter().flatten() {
                ensure!(ids.contains(sw.as_str()), "bilinmeyen switch: {sw}");
            }
        }
        Ok(())
    }

    /// `switch` ve üstündeki tüm switch'ler (döngüde sınırda kesilir).
    pub fn path_to_root(&self, switch: &str) -> Vec<String> {
        let mut path = vec![switch.to_owned()];
        let mut current = switch;
        while let Some(parent) = self
            .switches
            .iter()
            .find(|s| s.id == current)
            .and_then(|s| s.parent.as_deref())
        {
            path.push(parent.to_owned());
            if path.len() > self.switches.len() {
                break;
            }
            current = parent;
        }
        path
    }
}
