//! L2 korelasyona gönderim (mimari §10). Yalnız `mode = "advisory"`.

use anyhow::{Context, Result};
use ghostclock_core::config::{Config, Mode};
use ghostclock_core::event::HealthEvent;
use ghostclock_link::{client_config, spawn_sender, Message, TlsPaths};
use tokio::sync::mpsc;
use tracing::warn;

pub fn sender(cfg: &Config) -> Result<Option<mpsc::Sender<Message>>> {
    let Some(l2) = cfg
        .export
        .l2
        .as_ref()
        .filter(|_| cfg.mode == Mode::Advisory)
    else {
        return Ok(None);
    };
    let tls = TlsPaths {
        ca: l2.ca.clone(),
        cert: l2.cert.clone(),
        key: l2.key.clone(),
    };
    let tls = client_config(&tls).context("L2 TLS")?;
    spawn_sender(l2.endpoint.clone(), l2.server_name.clone(), tls).map(Some)
}

/// Durum geçişleri (kanıtlı olaylar) hep, diğerleri canlılık turunda gider.
pub fn send(tx: &mpsc::Sender<Message>, events: Vec<HealthEvent>, heartbeat: bool) {
    for event in events {
        if (heartbeat || !event.evidence.is_empty()) && tx.try_send(Message::Health(event)).is_err()
        {
            warn!("L2 kuyruğu dolu — olay atıldı");
        }
    }
}
