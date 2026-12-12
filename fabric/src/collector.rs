//! UDP syslog alıcısı: her datagramı sınıflandırır, olayları L2 kuyruğuna yazar.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use ghostclock_link::{FabricEvent, Message};
use metrics::counter;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{self, error::TrySendError};
use tracing::{debug, info, warn};

use crate::rules::{Classifier, Decision};

/// Daha uzun datagramlar kesilir; eşleşme satırın başındaki bölümde yapılır.
const BUFFER: usize = 8 * 1024;
/// Alma hatasında döngünün CPU'yu tüketmesini önleyen bekleme.
const ERROR_PAUSE: Duration = Duration::from_millis(100);
const DROPPED: &str = "ghostclock_fabric_dropped_total";

/// Kuyruk kapanana kadar çalışır. Kuyruk doluysa olay atılır, alım durmaz.
pub async fn run(
    sock: UdpSocket,
    mut classifier: Classifier,
    source: String,
    tx: mpsc::Sender<Message>,
) -> Result<()> {
    let mut buf = vec![0u8; BUFFER];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                warn!("syslog alınamadı: {e}");
                tokio::time::sleep(ERROR_PAUSE).await;
                continue;
            }
        };
        counter!("ghostclock_fabric_received_total").increment(1);
        let datagram = buf.get(..n).unwrap_or_default();
        handle(&mut classifier, &source, &tx, peer.ip(), datagram)?;
    }
}

fn handle(
    classifier: &mut Classifier,
    source: &str,
    tx: &mpsc::Sender<Message>,
    peer: IpAddr,
    datagram: &[u8],
) -> Result<()> {
    let (switch, kind) = match classifier.classify(peer, datagram, Instant::now()) {
        Decision::Emit { switch, kind } => (switch, kind),
        Decision::UnknownSource => {
            debug!("bilinmeyen syslog kaynağı: {peer}");
            counter!(DROPPED, "reason" => "unknown_source").increment(1);
            return Ok(());
        }
        Decision::NoRule => {
            counter!(DROPPED, "reason" => "no_rule").increment(1);
            return Ok(());
        }
        Decision::Duplicate => {
            counter!(DROPPED, "reason" => "duplicate").increment(1);
            return Ok(());
        }
    };
    let event = FabricEvent {
        source: source.to_owned(),
        switch: switch.clone(),
        kind: kind.clone(),
    };
    match tx.try_send(Message::Fabric(event)) {
        Ok(()) => {
            info!("fabric olayı: {switch} {kind}");
            counter!("ghostclock_fabric_emitted_total", "kind" => kind).increment(1);
        }
        Err(TrySendError::Full(_)) => {
            warn!("L2 kuyruğu dolu — olay atıldı: {switch} {kind}");
            classifier.forget(&switch, &kind);
            counter!(DROPPED, "reason" => "queue_full").increment(1);
        }
        Err(TrySendError::Closed(_)) => bail!("L2 göndericisi kapandı"),
    }
    Ok(())
}
