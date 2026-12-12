//! Olay tekilleştirme + arıza konumu (mimari §10.1). 40 node alarmı değil,
//! 1 olay + etkilenen node listesi.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ghostclock_core::config::Leg;
use ghostclock_core::event::HealthEvent;
use ghostclock_core::state::HealthState;
use ghostclock_link::FabricEvent;
use serde::Serialize;

use crate::config::Topology;
use crate::maintenance::Window;

/// Bu süre boyunca haber alınamayan node "kayıp" sayılır.
const STALE: Duration = Duration::from_secs(15);
/// Fabric olayının bir yol değişimini açıklayabileceği pencere.
const FABRIC_WINDOW: Duration = Duration::from_secs(30);
const MAX_TRACKED: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SuspectKind {
    GrandmasterOrCommonPath,
    LegBackbone,
    Switch,
    Host,
    AgentSilent,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Suspect {
    pub kind: SuspectKind,
    pub location: String,
    pub probability: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Incident {
    pub id: u64,
    pub suspect: Suspect,
    /// Etkilenen "node/bacak" listesi.
    pub affected: Vec<String>,
    pub evidence: Vec<String>,
    pub worst_state: HealthState,
    pub min_confidence: f64,
    /// Düşük öncelik: `fabric_explained` veya bir bakım penceresi.
    pub suppressed: bool,
    /// Eş zamanlı fabric değişimiyle açıklanabiliyor.
    pub fabric_explained: bool,
    /// Etkilenen her node/bacağı kapsayan etkin bakım penceresinin adı.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Opened(Incident),
    Updated(Incident),
    Resolved(Incident),
}

type NodeLeg = (String, &'static str);
type Key = (SuspectKind, String);

struct Seen {
    event: HealthEvent,
    at: Instant,
}

/// Değerlendirme zamanı: süreler için monoton, pencereler için duvar saati.
#[derive(Clone, Copy)]
struct Clock {
    now: Instant,
    unix_s: i64,
}

pub struct Engine {
    topology: Topology,
    windows: Vec<Window>,
    latest: BTreeMap<(String, String), Seen>,
    fabric: Vec<(FabricEvent, Instant)>,
    open: BTreeMap<Key, Incident>,
    /// Açık olayların açılış anı.
    opened_at: BTreeMap<Key, Instant>,
    next_id: u64,
}

fn leg_name(leg: Leg) -> &'static str {
    match leg {
        Leg::A => "A",
        Leg::B => "B",
        Leg::Unknown => "?",
    }
}

impl Engine {
    pub fn new(topology: Topology) -> Self {
        Self {
            topology,
            windows: Vec::new(),
            latest: BTreeMap::new(),
            fabric: Vec::new(),
            open: BTreeMap::new(),
            opened_at: BTreeMap::new(),
            next_id: 1,
        }
    }

    pub fn ingest(&mut self, event: HealthEvent, now: Instant) {
        let key = (event.node_id.clone(), event.iface.clone());
        if self.latest.len() >= MAX_TRACKED && !self.latest.contains_key(&key) {
            return;
        }
        self.latest.insert(key, Seen { event, at: now });
    }

    pub fn ingest_fabric(&mut self, event: FabricEvent, now: Instant) {
        self.fabric
            .retain(|(_, at)| now.saturating_duration_since(*at) < FABRIC_WINDOW);
        if self.fabric.len() < MAX_TRACKED {
            self.fabric.push((event, now));
        }
    }

    pub fn open_incidents(&self) -> impl Iterator<Item = &Incident> {
        self.open.values()
    }

    pub fn set_maintenance(&mut self, windows: Vec<Window>) {
        self.windows = windows;
    }

    /// [`Self::evaluate_at`], bakım pencereleri için şu anki duvar saatiyle.
    pub fn evaluate(&mut self, now: Instant) -> Vec<Change> {
        let unix_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        self.evaluate_at(now, unix_s)
    }

    /// Güncel durumdan olay kümesini hesapla; öncekine göre farkı döndür.
    pub fn evaluate_at(&mut self, now: Instant, unix_s: i64) -> Vec<Change> {
        let mut current = self.localize(Clock { now, unix_s });
        let mut changes = Vec::new();

        let gone: Vec<Key> = self
            .open
            .keys()
            .filter(|k| !current.contains_key(*k))
            .cloned()
            .collect();
        for key in gone {
            self.opened_at.remove(&key);
            if let Some(incident) = self.open.remove(&key) {
                changes.push(Change::Resolved(incident));
            }
        }
        for (key, mut incident) in std::mem::take(&mut current) {
            // Fabric olayları (UDP syslog) taklit edilebilir: açılışından
            // FABRIC_WINDOW sonra olay artık fabric ile susturulamaz.
            let opened = *self.opened_at.entry(key.clone()).or_insert(now);
            if now.saturating_duration_since(opened) >= FABRIC_WINDOW {
                incident.fabric_explained = false;
                incident.suppressed = incident.maintenance.is_some();
            }
            match self.open.get(&key) {
                Some(old) => {
                    incident.id = old.id;
                    let material = old.affected != incident.affected
                        || old.worst_state != incident.worst_state
                        || old.suppressed != incident.suppressed
                        || old.maintenance != incident.maintenance;
                    self.open.insert(key, incident.clone());
                    if material {
                        changes.push(Change::Updated(incident));
                    }
                }
                None => {
                    incident.id = self.next_id;
                    self.next_id += 1;
                    self.open.insert(key, incident.clone());
                    changes.push(Change::Opened(incident));
                }
            }
        }
        changes
    }

    /// Etkilenen her node/bacağı kapsayan ilk etkin pencere.
    fn covering_window(&self, affected: &[NodeLeg], unix_s: i64) -> Option<String> {
        let covers_all = |w: &&Window| {
            !affected.is_empty() && affected.iter().all(|(n, l)| w.covers(&self.topology, n, l))
        };
        self.windows
            .iter()
            .filter(|w| w.active(unix_s))
            .find(covers_all)
            .map(|w| w.name().to_owned())
    }

    fn localize(&self, clock: Clock) -> BTreeMap<Key, Incident> {
        let now = clock.now;
        let mut all = BTreeSet::<NodeLeg>::new();
        let mut bad = BTreeMap::<NodeLeg, &HealthEvent>::new();
        let mut silent = BTreeSet::<NodeLeg>::new();
        for seen in self.latest.values() {
            let e = &seen.event;
            let id = (e.node_id.clone(), leg_name(e.leg));
            if now.saturating_duration_since(seen.at) > STALE {
                silent.insert(id);
                continue;
            }
            all.insert(id.clone());
            if e.state >= HealthState::Degraded {
                bad.insert(id, e);
            }
        }

        let mut found = BTreeMap::new();
        for (node, leg) in &silent {
            let suspect = Suspect {
                kind: SuspectKind::AgentSilent,
                location: format!("{node}/{leg}"),
                probability: 1.0,
            };
            let text = format!("{node}/{leg}: {} sn'dir telemetri yok", STALE.as_secs());
            self.add(
                &mut found,
                suspect,
                &[(node.clone(), leg)],
                vec![text],
                &bad,
                clock,
            );
        }

        let mut unexplained: BTreeSet<NodeLeg> = bad.keys().cloned().collect();
        let distinct = |set: &BTreeSet<NodeLeg>| {
            set.iter()
                .map(|(n, _)| n.as_str())
                .collect::<BTreeSet<_>>()
                .len()
        };

        // 1) Gözlenen her şey bozuk -> GM / ortak yol.
        if distinct(&unexplained) >= 2 && unexplained.len() == all.len() {
            let affected: Vec<NodeLeg> = unexplained.iter().cloned().collect();
            let gm_changed = bad.values().any(|e| e.signals.gm_identity_changed);
            let suspect = Suspect {
                kind: SuspectKind::GrandmasterOrCommonPath,
                location: "tesis".into(),
                probability: if gm_changed { 0.95 } else { 0.8 },
            };
            self.add(&mut found, suspect, &affected, Vec::new(), &bad, clock);
            return found;
        }

        // 2) Bir bacaktaki herkes bozuk, diğer bacak temiz -> o ağın omurgası.
        for leg in ["A", "B"] {
            let on_leg: Vec<NodeLeg> = all.iter().filter(|(_, l)| *l == leg).cloned().collect();
            let other_clean = all.iter().any(|x| x.1 != leg && !bad.contains_key(x));
            if on_leg.len() >= 2 && other_clean && on_leg.iter().all(|x| unexplained.contains(x)) {
                let suspect = Suspect {
                    kind: SuspectKind::LegBackbone,
                    location: format!("ağ {leg}"),
                    probability: 0.85,
                };
                self.add(&mut found, suspect, &on_leg, Vec::new(), &bad, clock);
                unexplained.retain(|x| !on_leg.contains(x));
            }
        }

        // 3) Altındaki herkes bozuk olan switch'ler; en çok node açıklayan (eşitse
        //    en derindeki) önce.
        let mut candidates: Vec<(usize, usize, &str, Vec<NodeLeg>)> = self
            .topology
            .switches
            .iter()
            .filter_map(|s| {
                let under: Vec<NodeLeg> = all
                    .iter()
                    .filter(|(n, l)| {
                        self.topology
                            .switch_of(n, l)
                            .is_some_and(|sw| self.topology.path_to_root(sw).contains(&s.id))
                    })
                    .cloned()
                    .collect();
                let nodes = under.iter().map(|(n, _)| n).collect::<BTreeSet<_>>().len();
                let depth = self.topology.path_to_root(&s.id).len();
                (nodes >= 2 && under.iter().all(|x| bad.contains_key(x))).then_some((
                    under.len(),
                    depth,
                    s.id.as_str(),
                    under,
                ))
            })
            .collect();
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
        for (_, _, switch, under) in candidates {
            if under.iter().all(|x| unexplained.contains(x)) {
                let suspect = Suspect {
                    kind: SuspectKind::Switch,
                    location: switch.to_owned(),
                    probability: 0.8,
                };
                self.add(&mut found, suspect, &under, Vec::new(), &bad, clock);
                unexplained.retain(|x| !under.contains(x));
            }
        }

        // 4) Kalanlar tek tek uç cihaz.
        for (node, leg) in unexplained {
            let suspect = Suspect {
                kind: SuspectKind::Host,
                location: format!("{node}/{leg}"),
                probability: 0.7,
            };
            self.add(&mut found, suspect, &[(node, leg)], Vec::new(), &bad, clock);
        }
        found
    }

    /// Yol gecikmesi sıçraması + etkilenen yolda eş zamanlı fabric değişimi.
    fn explained_by_fabric(
        &self,
        affected: &[NodeLeg],
        events: &[&HealthEvent],
        now: Instant,
    ) -> bool {
        let only_path = !events.is_empty()
            && events.iter().all(|e| {
                e.signals.path_delay_anomaly
                    && !e.signals.rtp_degraded
                    && !e.signals.gm_identity_changed
            });
        only_path
            && self.fabric.iter().any(|(f, at)| {
                now.saturating_duration_since(*at) < FABRIC_WINDOW
                    && affected.iter().any(|(n, l)| {
                        self.topology
                            .switch_of(n, l)
                            .is_some_and(|sw| self.topology.path_to_root(sw).contains(&f.switch))
                    })
            })
    }

    fn add(
        &self,
        found: &mut BTreeMap<Key, Incident>,
        suspect: Suspect,
        affected: &[NodeLeg],
        mut evidence: Vec<String>,
        bad: &BTreeMap<NodeLeg, &HealthEvent>,
        clock: Clock,
    ) {
        let events: Vec<&HealthEvent> = affected
            .iter()
            .filter_map(|x| bad.get(x).copied())
            .collect();
        for e in &events {
            evidence.push(format!(
                "{}/{} {} offset={}ns health={:.0} conf={:.2}",
                e.node_id,
                leg_name(e.leg),
                e.state.as_str(),
                e.offset_ns,
                e.health,
                e.confidence
            ));
        }
        let fabric_explained = self.explained_by_fabric(affected, &events, clock.now);
        let maintenance = self.covering_window(affected, clock.unix_s);
        let incident = Incident {
            id: 0,
            affected: affected.iter().map(|(n, l)| format!("{n}/{l}")).collect(),
            worst_state: events
                .iter()
                .map(|e| e.state)
                .max()
                .unwrap_or(HealthState::Degraded),
            min_confidence: events.iter().map(|e| e.confidence).fold(1.0, f64::min),
            suppressed: fabric_explained || maintenance.is_some(),
            fabric_explained,
            maintenance,
            evidence,
            suspect,
        };
        found.insert(
            (incident.suspect.kind, incident.suspect.location.clone()),
            incident,
        );
    }
}
