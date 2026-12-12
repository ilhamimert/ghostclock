//! Bakım pencereleri, motor/pencere etkileşimi ve yapılandırma.

use std::time::Instant;

use ghostclock_core::config::Leg;
use ghostclock_core::event::{HealthEvent, Signals};
use ghostclock_core::state::HealthState;
use ghostclock_correlator::config::{Config, Node, Switch, Topology};
use ghostclock_correlator::engine::{Change, Engine, Incident};
use ghostclock_correlator::maintenance::{parse_rfc3339_utc, MaintenanceCfg, WeeklyCfg, Window};

// ---------------------------------------------------------------- bakım

const MONDAY: i64 = 1_704_067_200; // 2024-01-01T00:00:00Z
const DAY: i64 = 86_400;

fn weekly(days: &[&str], start: &str, end: &str) -> MaintenanceCfg {
    MaintenanceCfg {
        name: "haftalık".into(),
        scope: vec!["*".into()],
        weekly: Some(WeeklyCfg {
            days: days.iter().map(|d| d.to_string()).collect(),
            start: start.into(),
            end: end.into(),
        }),
        from: None,
        to: None,
    }
}

fn once(name: &str, scope: &[&str], from: &str, to: &str) -> MaintenanceCfg {
    MaintenanceCfg {
        name: name.into(),
        scope: scope.iter().map(|s| s.to_string()).collect(),
        weekly: None,
        from: Some(from.into()),
        to: Some(to.into()),
    }
}

#[test]
fn rfc3339_utc_parsing() {
    assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z").unwrap(), 0);
    assert_eq!(
        parse_rfc3339_utc("2000-02-29T12:00:00Z").unwrap(),
        951_825_600
    );
    assert_eq!(parse_rfc3339_utc("2024-01-01T00:00:00Z").unwrap(), MONDAY);
    for bad in [
        "2024-01-01",
        "2024-01-01T00:00:00+03:00",
        "2024-01-01T00:00:00z",
        "2023-02-29T00:00:00Z",
        "2024-13-01T00:00:00Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:60:00Z",
        "2024-01-01 00:00:00Z",
        "+024-01-01T00:00:00Z",
        "2024-01-01T00:00:0éZ",
    ] {
        assert!(parse_rfc3339_utc(bad).is_err(), "kabul edildi: {bad}");
    }
}

#[test]
fn weekly_window_across_days() {
    let w = Window::from_cfg(&weekly(&["mon", "sun"], "22:00", "24:00")).unwrap();
    assert!(w.active(MONDAY + 22 * 3600));
    assert!(w.active(MONDAY + DAY - 1));
    assert!(!w.active(MONDAY + 22 * 3600 - 1));
    assert!(!w.active(MONDAY + DAY + 23 * 3600), "salı");
    assert!(w.active(MONDAY + 6 * DAY + 23 * 3600), "pazar");
    assert!(!w.active(MONDAY + 5 * DAY + 23 * 3600), "cumartesi");
}

#[test]
fn one_off_window_is_half_open() {
    let w = Window::from_cfg(&once(
        "tek",
        &["*"],
        "2024-01-01T00:00:00Z",
        "2024-01-01T01:00:00Z",
    ))
    .unwrap();
    assert!(!w.active(MONDAY - 1));
    assert!(w.active(MONDAY));
    assert!(!w.active(MONDAY + 3600));
}

#[test]
fn invalid_windows_are_rejected() {
    let fails = |c: MaintenanceCfg| assert!(Window::from_cfg(&c).is_err(), "{c:?}");
    fails(weekly(&["mon"], "10:00", "10:00"));
    fails(weekly(&["mon"], "10:00", "25:00"));
    fails(weekly(&["mon"], "24:00", "24:00"));
    fails(weekly(&["mon"], "9:00", "10:00"));
    fails(weekly(&["pazartesi"], "09:00", "10:00"));
    fails(weekly(&[], "09:00", "10:00"));
    let e = Window::from_cfg(&weekly(&["mon"], "23:00", "01:00")).unwrap_err();
    assert!(format!("{e:#}").contains("iki"), "{e:#}");
    let t = "2024-01-01T00:00:00Z";
    fails(once("a", &["*"], t, t));
    fails(once("a", &[], t, "2024-01-02T00:00:00Z"));
    fails(once("", &["*"], t, "2024-01-02T00:00:00Z"));
    let mut both = weekly(&["mon"], "09:00", "10:00");
    both.from = Some(t.into());
    fails(both);
    let mut half = once("a", &["*"], t, t);
    half.to = None;
    fails(half);
}

fn topology() -> Topology {
    let sw = |id: &str, parent: Option<&str>| Switch {
        id: id.into(),
        parent: parent.map(Into::into),
    };
    let node = |id: &str, a: &str| Node {
        id: id.into(),
        leg_a: Some(a.into()),
        leg_b: None,
    };
    Topology {
        switches: vec![
            sw("spine", None),
            sw("leaf-1", Some("spine")),
            sw("leaf-2", Some("spine")),
        ],
        nodes: vec![
            node("n1", "leaf-1"),
            node("n2", "leaf-1"),
            node("n3", "leaf-2"),
        ],
    }
}

fn event(node: &str, state: HealthState) -> HealthEvent {
    HealthEvent {
        node_id: node.into(),
        iface: "eth0".into(),
        leg: Leg::A,
        ts_unix_ms: 0,
        state,
        health: 40.0,
        confidence: 0.9,
        offset_ns: 1500,
        gm_identity: Some(1),
        signals: Signals::default(),
        evidence: vec![],
    }
}

fn window(scope: &[&str]) -> Window {
    let cfg = once(
        "plan",
        scope,
        "2024-01-01T00:00:00Z",
        "2024-01-01T01:00:00Z",
    );
    Window::from_cfg(&cfg).unwrap()
}

fn evaluate_bad(nodes: &[&str], windows: Vec<Window>) -> Vec<Incident> {
    let mut e = Engine::new(topology());
    e.set_maintenance(windows);
    let now = Instant::now();
    for node in ["n1", "n2", "n3"] {
        let state = if nodes.contains(&node) {
            HealthState::Degraded
        } else {
            HealthState::Healthy
        };
        e.ingest(event(node, state), now);
    }
    e.evaluate_at(now, MONDAY + 10);
    e.open_incidents().cloned().collect()
}

#[test]
fn window_must_cover_every_affected_node() {
    let all = ["n1", "n2", "n3"];
    // Yaprak penceresi, dışarıda bir node'u da etkileyen olayı bastırmaz.
    assert!(evaluate_bad(&all, vec![window(&["leaf-1"])])
        .iter()
        .all(|i| !i.suppressed && i.maintenance.is_none()));
    for scope in [&["spine"][..], &["*"], &["leaf-1", "n3"]] {
        let found = evaluate_bad(&all, vec![window(scope)]);
        assert!(!found.is_empty());
        assert!(found
            .iter()
            .all(|i| i.suppressed && i.maintenance.as_deref() == Some("plan")));
    }
    let leaf = evaluate_bad(&["n1", "n2"], vec![window(&["leaf-1"])]);
    assert!(leaf.iter().all(|i| i.suppressed && !i.fabric_explained));
}

#[test]
fn a_starting_window_updates_the_open_incident() {
    let mut e = Engine::new(topology());
    e.set_maintenance(vec![window(&["*"])]);
    let now = Instant::now();
    e.ingest(event("n1", HealthState::Degraded), now);
    let Change::Opened(opened) = e.evaluate_at(now, MONDAY - 10).remove(0) else {
        panic!("opened bekleniyordu");
    };
    assert!(!opened.suppressed);
    let Change::Updated(started) = e.evaluate_at(now, MONDAY + 1).remove(0) else {
        panic!("updated bekleniyordu");
    };
    assert!(started.suppressed);
    assert_eq!(started.maintenance.as_deref(), Some("plan"));
    assert!(e.evaluate_at(now, MONDAY + 2).is_empty());
    let Change::Updated(ended) = e.evaluate_at(now, MONDAY + 3600).remove(0) else {
        panic!("updated bekleniyordu");
    };
    assert!(!ended.suppressed);
}

// ---------------------------------------------------------------- config

const FULL: &str = r#"
listen = "127.0.0.1:9990"
[tls]
ca = "ca.pem"
cert = "c.pem"
key = "c.key"
[[notify.webhooks]]
name = "noc"
url = "https://noc.example/ghostclock"
ca = "noc-ca.pem"
hmac_secret_file = "secret"
authorization_file = "auth"
events = ["opened", "resolved"]
include_suppressed = true
timeout_ms = 2000
[[notify.webhooks]]
name = "yedek"
url = "http://127.0.0.1:8080/"
[otlp]
endpoint = "http://127.0.0.1:4318"
[[maintenance]]
name = "gece"
scope = ["leaf-1"]
weekly = { days = ["mon", "tue"], start = "01:00", end = "03:00" }
[[maintenance]]
name = "tek"
scope = ["*"]
from = "2024-01-01T00:00:00Z"
to = "2024-01-02T00:00:00Z"
"#;

#[test]
fn full_config_parses() {
    let c = Config::parse(FULL).unwrap();
    assert_eq!(c.notify.webhooks.len(), 2);
    assert_eq!(c.notify.webhooks[1].events.len(), 3);
    assert_eq!(c.notify.webhooks[1].timeout_ms, 5000);
    assert_eq!(c.otlp.as_ref().unwrap().timeout_ms, 5000);
    assert_eq!(c.maintenance_windows().unwrap().len(), 2);
}

#[test]
fn config_rejects_bad_urls_and_windows() {
    for (from, to) in [
        ("https://noc.example/ghostclock", "noc.example"),
        ("http://127.0.0.1:4318", "grpc://127.0.0.1:4317"),
        ("end = \"03:00\"", "end = \"00:30\""),
        ("ca = \"noc-ca.pem\"\n", ""),
    ] {
        assert!(
            Config::parse(&FULL.replace(from, to)).is_err(),
            "{from} -> {to}"
        );
    }
}
