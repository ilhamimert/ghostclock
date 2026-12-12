//! L1 → L2 sağlık olayı (mimari §10.2 `HealthEvent`). Tel formatı: JSON.

use serde::{Deserialize, Serialize};

use crate::config::Leg;
use crate::state::HealthState;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signals {
    pub rtp_degraded: bool,
    pub path_delay_anomaly: bool,
    pub gm_identity_changed: bool,
    pub servo_holdover: bool,
    pub servo_unlocked: bool,
    pub ptp_timeout: bool,
    pub pdv_trend_up: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthEvent {
    pub node_id: String,
    pub iface: String,
    pub leg: Leg,
    pub ts_unix_ms: u64,
    pub state: HealthState,
    pub health: f64,
    pub confidence: f64,
    pub offset_ns: i64,
    pub gm_identity: Option<u64>,
    #[serde(default)]
    pub signals: Signals,
    #[serde(default)]
    pub evidence: Vec<String>,
}
