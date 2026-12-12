//! Toplayıcı yapılandırması. Örnek: `deploy/fabric.toml`.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use anyhow::{ensure, Context, Result};
use ghostclock_core::config::L2Cfg;
use serde::Deserialize;

const MAX_KIND_LEN: usize = 32;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// Toplayıcı sertifikasının SAN adı; korelasyonda `fabric_sources` içinde olmalı.
    pub source: String,
    #[serde(default = "default_listen")]
    pub listen_syslog: String,
    #[serde(default)]
    pub prometheus_listen: Option<String>,
    /// Aynı (switch, kind) olayı bu süre içinde bir kez iletilir.
    #[serde(default = "default_dedupe")]
    pub dedupe_ms: u64,
    pub l2: L2Cfg,
    pub switches: Vec<SwitchCfg>,
    pub rules: Vec<RuleCfg>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SwitchCfg {
    /// Korelasyon topolojisindeki switch kimliği.
    pub id: String,
    /// Switch'in syslog gönderdiği kaynak adres(ler).
    pub addrs: Vec<IpAddr>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuleCfg {
    /// Satırda aranacak alt dize (büyük/küçük harf duyarsız).
    pub contains: String,
    pub kind: String,
}

fn default_listen() -> String {
    "0.0.0.0:5514".into()
}

fn default_dedupe() -> u64 {
    5000
}

/// IPv4-eşlemeli IPv6 adresi (`::ffff:a.b.c.d`) v4'e indirger.
pub fn normalize(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, IpAddr::V4),
        IpAddr::V4(_) => addr,
    }
}

/// Olay türü: `[a-z0-9-]{1,32}` (metrik etiketi olarak da kullanılır).
pub fn validate_kind(kind: &str) -> Result<()> {
    let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    ensure!(
        (1..=MAX_KIND_LEN).contains(&kind.len()) && kind.bytes().all(allowed),
        "geçersiz kind '{kind}': [a-z0-9-] ve en çok {MAX_KIND_LEN} karakter olmalı"
    );
    Ok(())
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text).context("config ayrıştırılamadı")?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        ensure!(!self.source.trim().is_empty(), "source boş olamaz");
        check_addr("listen_syslog", &self.listen_syslog)?;
        if let Some(addr) = &self.prometheus_listen {
            check_addr("prometheus_listen", addr)?;
        }
        self.validate_switches()?;
        self.validate_rules()
    }

    fn validate_switches(&self) -> Result<()> {
        ensure!(!self.switches.is_empty(), "en az bir switch gerekli");
        let mut ids = HashSet::new();
        let mut addrs = HashSet::new();
        for s in &self.switches {
            ensure!(!s.id.trim().is_empty(), "switch id boş olamaz");
            ensure!(ids.insert(s.id.as_str()), "switch id tekrarlı: {}", s.id);
            for a in &s.addrs {
                ensure!(addrs.insert(normalize(*a)), "adres iki kez eşlenmiş: {a}");
            }
        }
        Ok(())
    }

    fn validate_rules(&self) -> Result<()> {
        ensure!(!self.rules.is_empty(), "en az bir kural gerekli");
        for r in &self.rules {
            ensure!(!r.contains.is_empty(), "kuralda contains boş olamaz");
            validate_kind(&r.kind)?;
        }
        Ok(())
    }
}

fn check_addr(key: &str, value: &str) -> Result<()> {
    value
        .parse::<SocketAddr>()
        .map(drop)
        .with_context(|| format!("{key} 'adres:port' olmalı: {value}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
source = "fabric-collector"
[l2]
endpoint = "127.0.0.1:9990"
server_name = "correlator"
ca = "ca.pem"
cert = "c.pem"
key = "c.key"
[[switches]]
id = "leaf-a1"
addrs = ["192.0.2.1"]
[[rules]]
contains = "changed state to down"
kind = "link-down"
"#;

    fn error(text: &str) -> String {
        match Config::parse(text) {
            Ok(_) => panic!("kabul edilmemeliydi:\n{text}"),
            Err(e) => format!("{e:#}"),
        }
    }

    #[test]
    fn applies_defaults() {
        let cfg = Config::parse(BASE).unwrap();
        assert_eq!(cfg.listen_syslog, "0.0.0.0:5514");
        assert_eq!(cfg.prometheus_listen, None);
        assert_eq!(cfg.dedupe_ms, 5000);
    }

    #[test]
    fn rejects_invalid_configurations() {
        let second_switch = |id: &str, addr: &str| {
            format!("{BASE}[[switches]]\nid = \"{id}\"\naddrs = [\"{addr}\"]\n")
        };
        let cases = [
            (BASE.replace("\"fabric-collector\"", "\"  \""), "source"),
            (second_switch("leaf-a1", "192.0.2.2"), "tekrarlı"),
            (second_switch("leaf-a2", "192.0.2.1"), "iki kez"),
            (second_switch("leaf-a2", "::ffff:192.0.2.1"), "iki kez"),
            (second_switch("", "192.0.2.2"), "switch id boş"),
            (
                BASE.replace("\"changed state to down\"", "\"\""),
                "contains",
            ),
            (BASE.replace("\"link-down\"", "\"Link Down\""), "kind"),
            (BASE.replace("\"link-down\"", "\"\""), "kind"),
            (
                BASE.replace("\"link-down\"", &format!("\"{}\"", "a".repeat(33))),
                "kind",
            ),
            (format!("listen_syslog = \"5514\"\n{BASE}"), "listen_syslog"),
            (
                format!("prometheus_listen = \"x\"\n{BASE}"),
                "prometheus_listen",
            ),
        ];
        for (text, expected) in cases {
            let message = error(&text);
            assert!(message.contains(expected), "{expected}: {message}");
        }
    }

    #[test]
    fn requires_at_least_one_switch_and_rule() {
        let without = |table: &str| {
            let start = BASE.find(table).unwrap();
            let rest = &BASE[start + table.len()..];
            let end = rest
                .find("[[")
                .map_or(BASE.len(), |i| start + table.len() + i);
            format!("{}{}", &BASE[..start], &BASE[end..])
        };
        let no_switches = format!("switches = []\n{}", without("[[switches]]"));
        let no_rules = format!("rules = []\n{}", without("[[rules]]"));
        assert!(error(&no_switches).contains("en az bir switch"));
        assert!(error(&no_rules).contains("en az bir kural"));
    }

    #[test]
    fn example_config_is_valid() {
        Config::parse(include_str!("../../deploy/fabric.toml")).unwrap();
    }
}
