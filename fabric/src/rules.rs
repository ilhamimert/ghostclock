//! Syslog satırını (kaynak IP + metin) fabric olayına dönüştürür.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::config::{normalize, Config};

/// Yinelenen-bastırma tablosunun üst sınırı; aşılırsa tablo boşaltılır.
const MAX_SEEN: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Emit { switch: String, kind: String },
    UnknownSource,
    NoRule,
    Duplicate,
}

pub struct Classifier {
    sources: HashMap<IpAddr, String>,
    /// (küçük harfli alt dize, kind) — yapılandırma sırasıyla.
    rules: Vec<(String, String)>,
    dedupe: Duration,
    /// (switch, kind) -> son iletilme anı.
    seen: HashMap<(String, String), Instant>,
}

impl Classifier {
    pub fn new(cfg: &Config) -> Self {
        let sources = cfg
            .switches
            .iter()
            .flat_map(|s| s.addrs.iter().map(|a| (normalize(*a), s.id.clone())))
            .collect();
        let rules = cfg
            .rules
            .iter()
            .map(|r| (r.contains.to_lowercase(), r.kind.clone()))
            .collect();
        Self {
            sources,
            rules,
            dedupe: Duration::from_millis(cfg.dedupe_ms),
            seen: HashMap::new(),
        }
    }

    /// İlk uyan kural kazanır. Bozuk UTF-8 baytları yok sayılmaz, değiştirilir.
    pub fn classify(&mut self, src: IpAddr, datagram: &[u8], now: Instant) -> Decision {
        let Some(switch) = self.sources.get(&normalize(src)).cloned() else {
            return Decision::UnknownSource;
        };
        let line = String::from_utf8_lossy(datagram).to_lowercase();
        let Some((_, kind)) = self.rules.iter().find(|(c, _)| line.contains(c.as_str())) else {
            return Decision::NoRule;
        };
        let key = (switch, kind.clone());
        let recent = self
            .seen
            .get(&key)
            .is_some_and(|at| now.saturating_duration_since(*at) < self.dedupe);
        if recent {
            return Decision::Duplicate;
        }
        self.remember(key.clone(), now);
        Decision::Emit {
            switch: key.0,
            kind: key.1,
        }
    }

    /// İletilemeyen olayın bastırma kaydını siler; bir sonraki satır yeniden denenir.
    pub fn forget(&mut self, switch: &str, kind: &str) {
        self.seen.remove(&(switch.to_owned(), kind.to_owned()));
    }

    fn remember(&mut self, key: (String, String), now: Instant) {
        if self.seen.len() >= MAX_SEEN {
            self.seen.clear();
        }
        self.seen.insert(key, now);
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    const CONFIG: &str = r#"
source = "fabric-collector"
dedupe_ms = 1000
[l2]
endpoint = "127.0.0.1:9990"
server_name = "correlator"
ca = "ca.pem"
cert = "c.pem"
key = "c.key"
[[switches]]
id = "leaf-a1"
addrs = ["192.0.2.1", "2001:db8::1"]
[[switches]]
id = "leaf-b1"
addrs = ["::ffff:192.0.2.2"]
[[rules]]
contains = "Changed State To Administratively Down"
kind = "link-admin-down"
[[rules]]
contains = "down"
kind = "link-down"
"#;

    fn classifier() -> Classifier {
        Classifier::new(&Config::parse(CONFIG).unwrap())
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn emit(switch: &str, kind: &str) -> Decision {
        Decision::Emit {
            switch: switch.into(),
            kind: kind.into(),
        }
    }

    #[test]
    fn ignores_unknown_sources() {
        let d = classifier().classify(ip("198.51.100.9"), b"down", Instant::now());
        assert_eq!(d, Decision::UnknownSource);
    }

    #[test]
    fn reports_lines_without_a_matching_rule() {
        let d = classifier().classify(ip("192.0.2.1"), b"config saved", Instant::now());
        assert_eq!(d, Decision::NoRule);
    }

    #[test]
    fn first_matching_rule_wins_regardless_of_case() {
        let line = b"<189>Eth1, changed state to ADMINISTRATIVELY DOWN";
        let d = classifier().classify(ip("2001:db8::1"), line, Instant::now());
        assert_eq!(d, emit("leaf-a1", "link-admin-down"));
    }

    #[test]
    fn tolerates_invalid_utf8() {
        let d = classifier().classify(ip("192.0.2.1"), b"\xff\xfe link DOWN", Instant::now());
        assert_eq!(d, emit("leaf-a1", "link-down"));
    }

    #[test]
    fn normalises_ipv4_mapped_addresses_on_both_sides() {
        let now = Instant::now();
        let mut c = classifier();
        let a = c.classify(ip("::ffff:192.0.2.1"), b"down", now);
        assert_eq!(a, emit("leaf-a1", "link-down"));
        let b = c.classify(ip("192.0.2.2"), b"down", now);
        assert_eq!(b, emit("leaf-b1", "link-down"));
    }

    #[test]
    fn suppresses_duplicates_until_the_window_expires() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut c = classifier();
        let src = ip("192.0.2.1");
        assert_eq!(
            c.classify(src, b"down", at(0)),
            emit("leaf-a1", "link-down")
        );
        assert_eq!(c.classify(src, b"down", at(600)), Decision::Duplicate);
        // Pencere son İLETİLEN olaydan sayılır; yinelenenler onu uzatmaz.
        assert_eq!(
            c.classify(src, b"down", at(1000)),
            emit("leaf-a1", "link-down")
        );
        let other = c.classify(ip("192.0.2.2"), b"down", at(1001));
        assert_eq!(other, emit("leaf-b1", "link-down"));
    }

    #[test]
    fn forgotten_events_are_emitted_again() {
        let now = Instant::now();
        let mut c = classifier();
        let src = ip("192.0.2.1");
        c.classify(src, b"down", now);
        c.forget("leaf-a1", "link-down");
        assert_eq!(c.classify(src, b"down", now), emit("leaf-a1", "link-down"));
    }

    #[test]
    fn dedupe_map_stays_bounded() {
        let mut c = classifier();
        let now = Instant::now();
        for i in 0..=MAX_SEEN {
            c.remember((format!("sw-{i}"), "link-down".into()), now);
        }
        assert!(c.seen.len() <= MAX_SEEN);
    }
}
