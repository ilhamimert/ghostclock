//! Node → korelasyon taşıması (mimari §11.2): karşılıklı TLS, satır başına bir
//! JSON mesaj. Sunucu, mesajdaki kimliğin istemci sertifikasının SAN'ı ile
//! eşleştiğini doğrular — bir node başka bir node adına konuşamaz.

mod client;
mod server;
mod tls;

pub use client::spawn_sender;
pub use server::serve;
pub use tls::{client_config, server_config, TlsPaths};

use ghostclock_core::event::HealthEvent;
use serde::{Deserialize, Serialize};

/// Tek satırın üst sınırı (bellek tüketme saldırısına karşı).
pub const MAX_LINE: u64 = 64 * 1024;

/// Fabric (switch) telemetrisi: meşru rerouting'i arızadan ayırmak için (§10.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FabricEvent {
    pub source: String,
    pub switch: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Message {
    Health(HealthEvent),
    Fabric(FabricEvent),
}

impl Message {
    /// Mesajın adına konuştuğu kimlik.
    pub fn sender(&self) -> &str {
        match self {
            Message::Health(e) => &e.node_id,
            Message::Fabric(e) => &e.source,
        }
    }
}
