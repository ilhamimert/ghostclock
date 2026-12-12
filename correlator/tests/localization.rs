//! Mimari §10.1 korelasyon kuralları.

use std::time::{Duration, Instant};

use ghostclock_core::config::Leg;
use ghostclock_core::event::{HealthEvent, Signals};
use ghostclock_core::state::HealthState;
use ghostclock_correlator::config::{Node, Switch, Topology};
use ghostclock_correlator::engine::{Change, Engine, Incident, SuspectKind};
use ghostclock_link::FabricEvent;

fn topology() -> Topology {
    let sw = |id: &str, parent: Option<&str>| Switch {
        id: id.into(),
        parent: parent.map(Into::into),
    };
    let node = |id: &str, a: &str, b: &str| Node {
        id: id.into(),
        leg_a: Some(a.into()),
        leg_b: Some(b.into()),
    };
    Topology {
        switches: vec![
            sw("spine-a", None),
            sw("leaf-a1", Some("spine-a")),
            sw("leaf-a2", Some("spine-a")),
            sw("spine-b", None),
            sw("leaf-b1", Some("spine-b")),
        ],
        nodes: vec![
            node("n1", "leaf-a1", "leaf-b1"),
            node("n2", "leaf-a1", "leaf-b1"),
            node("n3", "leaf-a2", "leaf-b1"),
            node("n4", "leaf-a2", "leaf-b1"),
        ],
    }
}

fn event(node: &str, leg: Leg, state: HealthState) -> HealthEvent {
    HealthEvent {
        node_id: node.into(),
        iface: if leg == Leg::A { "eth0" } else { "eth1" }.into(),
        leg,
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

/// Her node iki bacağıyla rapor verir; `bad` doğruysa DEGRADED.
fn run(bad: impl Fn(&str, Leg) -> bool) -> Vec<Incident> {
    let mut e = Engine::new(topology());
    let now = Instant::now();
    for node in ["n1", "n2", "n3", "n4"] {
        for leg in [Leg::A, Leg::B] {
            let state = if bad(node, leg) {
                HealthState::Degraded
            } else {
                HealthState::Healthy
            };
            e.ingest(event(node, leg, state), now);
        }
    }
    e.evaluate(now);
    e.open_incidents().cloned().collect()
}

fn suspects(incidents: &[Incident]) -> Vec<(SuspectKind, &str)> {
    incidents
        .iter()
        .map(|i| (i.suspect.kind, i.suspect.location.as_str()))
        .collect()
}

#[test]
fn example_config_is_valid() {
    ghostclock_correlator::config::Config::parse(include_str!("../../deploy/correlator.toml"))
        .unwrap();
}

#[test]
fn everything_bad_points_to_grandmaster() {
    let i = run(|_, _| true);
    assert_eq!(
        suspects(&i),
        [(SuspectKind::GrandmasterOrCommonPath, "tesis")]
    );
    assert_eq!(i[0].affected.len(), 8);
}

#[test]
fn one_whole_leg_points_to_that_network() {
    let i = run(|_, leg| leg == Leg::A);
    assert_eq!(suspects(&i), [(SuspectKind::LegBackbone, "ağ A")]);
}

#[test]
fn all_nodes_under_one_leaf_point_to_the_leaf() {
    let i = run(|n, leg| leg == Leg::A && (n == "n1" || n == "n2"));
    assert_eq!(suspects(&i), [(SuspectKind::Switch, "leaf-a1")]);
}

#[test]
fn single_receiver_points_to_the_host() {
    let i = run(|n, leg| n == "n3" && leg == Leg::A);
    assert_eq!(suspects(&i), [(SuspectKind::Host, "n3/A")]);
}

#[test]
fn incidents_keep_their_id_and_resolve() {
    let mut e = Engine::new(topology());
    let now = Instant::now();
    e.ingest(event("n1", Leg::A, HealthState::Degraded), now);
    let Change::Opened(opened) = e.evaluate(now).remove(0) else {
        panic!("opened bekleniyordu");
    };
    assert!(e.evaluate(now).is_empty());
    e.ingest(event("n1", Leg::A, HealthState::Healthy), now);
    let Change::Resolved(resolved) = e.evaluate(now).remove(0) else {
        panic!("resolved bekleniyordu");
    };
    assert_eq!(opened.id, resolved.id);
}

#[test]
fn silent_agent_is_reported() {
    let mut e = Engine::new(topology());
    let now = Instant::now();
    e.ingest(event("n1", Leg::A, HealthState::Healthy), now);
    e.evaluate(now + Duration::from_secs(60));
    let i: Vec<_> = e.open_incidents().cloned().collect();
    assert_eq!(suspects(&i), [(SuspectKind::AgentSilent, "n1/A")]);
}

#[test]
fn path_change_with_fabric_event_is_suppressed() {
    let mut e = Engine::new(topology());
    let now = Instant::now();
    let mut bad = event("n1", Leg::A, HealthState::Degraded);
    bad.signals.path_delay_anomaly = true;
    e.ingest(bad, now);
    e.ingest_fabric(
        FabricEvent {
            source: "fabric".into(),
            switch: "spine-a".into(),
            kind: "ecmp-rehash".into(),
        },
        now,
    );
    e.evaluate(now);
    assert!(e.open_incidents().all(|i| i.suppressed));
}

/// Syslog (UDP) taklit edilebilir: tekrarlanan fabric satırları bir olayı
/// süresiz susturamamalı.
#[test]
fn repeated_fabric_events_cannot_suppress_an_incident_forever() {
    let mut e = Engine::new(topology());
    let start = Instant::now();
    let mut bad = event("n1", Leg::A, HealthState::Degraded);
    bad.signals.path_delay_anomaly = true;
    for secs in [0, 10, 20, 30, 40] {
        let now = start + Duration::from_secs(secs);
        e.ingest(bad.clone(), now);
        e.ingest_fabric(
            FabricEvent {
                source: "fabric".into(),
                switch: "spine-a".into(),
                kind: "link-down".into(),
            },
            now,
        );
        e.evaluate(now);
        let suppressed = e.open_incidents().all(|i| i.suppressed);
        assert_eq!(suppressed, secs < 30, "{secs}. saniye");
    }
}
