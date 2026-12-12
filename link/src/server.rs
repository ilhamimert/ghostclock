//! Korelasyon tarafı: bağlantı kabulü, kimlik denetimi, mesaj akışı.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;
use tracing::warn;
// rustls-webpki crate'inin lib adı `webpki`.

use crate::{Message, MAX_LINE};

const MAX_CONNECTIONS: usize = 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Dinleyici kapanana kadar bağlantı kabul eder; doğrulanan mesajları `tx`'e yazar.
pub async fn serve(listener: TcpListener, config: Arc<ServerConfig>, tx: mpsc::Sender<Message>) {
    let acceptor = TlsAcceptor::from(config);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            warn!("{peer}: bağlantı sınırı dolu");
            continue;
        };
        let (acceptor, tx) = (acceptor.clone(), tx.clone());
        tokio::spawn(async move {
            if let Err(e) = handle(stream, acceptor, tx).await {
                warn!("{peer}: {e:#}");
            }
            drop(slot);
        });
    }
}

fn cert_matches(cert: &CertificateDer<'_>, name: &str) -> bool {
    let Ok(cert) = webpki::EndEntityCert::try_from(cert) else {
        return false;
    };
    let Ok(name) = ServerName::try_from(name) else {
        return false;
    };
    cert.verify_is_valid_for_subject_name(&name).is_ok()
}

async fn handle(stream: TcpStream, acceptor: TlsAcceptor, tx: mpsc::Sender<Message>) -> Result<()> {
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .context("TLS el sıkışma zaman aşımı")??;
    let cert = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .context("istemci sertifikası yok")?
        .clone();

    let mut reader = BufReader::new(tls);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut reader)
            .take(MAX_LINE)
            .read_until(b'\n', &mut line)
            .await?;
        if n == 0 {
            return Ok(());
        }
        if !line.ends_with(b"\n") {
            bail!("satır sınırı aşıldı veya yarım mesaj");
        }
        let msg: Message = serde_json::from_slice(&line).context("geçersiz mesaj")?;
        if !cert_matches(&cert, msg.sender()) {
            bail!("sertifika '{}' adına konuşamaz", msg.sender());
        }
        if tx.send(msg).await.is_err() {
            return Ok(());
        }
    }
}
