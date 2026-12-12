//! L3 danışman (mimari §9.2, §11.3). ÖNERİ üretir; hiçbir cihaza komut göndermez.
//!
//! `automation_eligible`, bir insanın (veya ileride ayrı bir uygulayıcının)
//! "bu öneri otomasyon kapılarından geçerdi" bilgisidir; engelleyen kapılar
//! `blocked_by` içinde açıkça listelenir.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::engine::{Incident, SuspectKind};

const RATE_WINDOW: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub min_confidence: f64,
    /// Bir öneri en fazla bu kadar node/bacağı kapsıyorsa otomasyona uygundur.
    pub max_blast_radius: usize,
    pub max_eligible_per_hour: usize,
    /// Bu dosya VARSA her şey salt-gözlem olur (kill-switch).
    pub kill_switch: PathBuf,
    /// Change-freeze: hiçbir öneri otomasyona uygun sayılmaz.
    pub change_freeze: bool,
    /// Otomasyon opt-in; varsayılan kapalı.
    pub allow_automation: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_confidence: 0.8,
            max_blast_radius: 4,
            max_eligible_per_hour: 3,
            kill_switch: "/etc/ghostclock/kill-switch".into(),
            change_freeze: false,
            allow_automation: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Recommendation {
    pub incident_id: u64,
    pub action: String,
    pub target: String,
    pub automation_eligible: bool,
    pub blocked_by: Vec<&'static str>,
}

pub struct Advisor {
    policy: Policy,
    recent: VecDeque<Instant>,
}

/// GM / BMCA / priority ayarlarına dokunan hiçbir öneri yoktur (§11.3).
fn action_for(kind: SuspectKind) -> &'static str {
    match kind {
        SuspectKind::GrandmasterOrCommonPath => {
            "GM sağlığını ve BMCA'nın yedek GM'e geçişini DOĞRULA (zorlama)"
        }
        SuspectKind::LegBackbone => {
            "bu ağın omurgasını incele; diğer bacağın ST 2022-7 korumasını doğrula"
        }
        SuspectKind::Switch => "switch portları, QoS/kuyruk, IGMP/PIM ve PTP BC durumunu incele",
        SuspectKind::Host => "host NIC, kablo/optik ve ptp4l durumunu incele",
        SuspectKind::AgentSilent => "ajan servisini ve yönetim ağını kontrol et",
    }
}

impl Advisor {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            recent: VecDeque::new(),
        }
    }

    pub fn advise(&mut self, incident: &Incident, now: Instant) -> Recommendation {
        while self
            .recent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= RATE_WINDOW)
        {
            self.recent.pop_front();
        }
        let p = &self.policy;
        let gates = [
            (!p.allow_automation, "otomasyon kapalı"),
            (p.kill_switch.exists(), "kill-switch"),
            (p.change_freeze, "change-freeze"),
            (incident.suppressed, "fabric değişimiyle açıklanıyor"),
            (incident.min_confidence < p.min_confidence, "düşük güven"),
            (incident.affected.len() < 2, "tek kaynaklı kanıt"),
            (
                incident.affected.len() > p.max_blast_radius,
                "blast-radius aşımı",
            ),
            (
                incident.suspect.kind != SuspectKind::Switch,
                "insan kararı gerektiren tür",
            ),
            (
                self.recent.len() >= p.max_eligible_per_hour,
                "saatlik sınır",
            ),
        ];
        let blocked_by: Vec<&'static str> = gates
            .into_iter()
            .filter_map(|(blocked, why)| blocked.then_some(why))
            .collect();
        if blocked_by.is_empty() {
            self.recent.push_back(now);
        }
        Recommendation {
            incident_id: incident.id,
            action: action_for(incident.suspect.kind).to_owned(),
            target: incident.suspect.location.clone(),
            automation_eligible: blocked_by.is_empty(),
            blocked_by,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Suspect;
    use ghostclock_core::state::HealthState;

    fn incident(affected: usize) -> Incident {
        Incident {
            id: 1,
            suspect: Suspect {
                kind: SuspectKind::Switch,
                location: "leaf-1".into(),
                probability: 0.8,
            },
            affected: (0..affected).map(|i| format!("n{i}/A")).collect(),
            evidence: vec![],
            worst_state: HealthState::Critical,
            min_confidence: 0.9,
            suppressed: false,
        }
    }

    fn enabled() -> Policy {
        Policy {
            allow_automation: true,
            kill_switch: "olmayan-dosya".into(),
            ..Policy::default()
        }
    }

    #[test]
    fn default_policy_never_allows_automation() {
        let mut a = Advisor::new(Policy::default());
        assert!(!a.advise(&incident(2), Instant::now()).automation_eligible);
    }

    #[test]
    fn gates_blast_radius_and_single_source() {
        let mut a = Advisor::new(enabled());
        assert_eq!(
            a.advise(&incident(1), Instant::now()).blocked_by,
            ["tek kaynaklı kanıt"]
        );
        assert_eq!(
            a.advise(&incident(9), Instant::now()).blocked_by,
            ["blast-radius aşımı"]
        );
    }

    #[test]
    fn rate_limits_eligible_recommendations() {
        let mut a = Advisor::new(enabled());
        let now = Instant::now();
        for _ in 0..3 {
            assert!(a.advise(&incident(2), now).automation_eligible);
        }
        assert!(!a.advise(&incident(2), now).automation_eligible);
        assert!(
            a.advise(&incident(2), now + RATE_WINDOW)
                .automation_eligible
        );
    }

    #[test]
    fn kill_switch_blocks_everything() {
        let file = std::env::temp_dir().join(format!("gc-kill-{}", std::process::id()));
        std::fs::write(&file, "").unwrap();
        let mut a = Advisor::new(Policy {
            kill_switch: file.clone(),
            ..enabled()
        });
        assert_eq!(
            a.advise(&incident(2), Instant::now()).blocked_by,
            ["kill-switch"]
        );
        std::fs::remove_file(file).unwrap();
    }
}
