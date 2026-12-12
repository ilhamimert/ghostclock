//! Node tarafı: sınırlı kuyruk + yeniden bağlanan gönderici. Korelasyon
//! sunucusu yoksa ajan etkilenmez; en eski olmayan fazlalık atılır.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::TlsConnector;
use tracing::warn;

use crate::Message;

const QUEUE: usize = 1024;
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// `endpoint` = "host:port"; `server_name` sunucu sertifikasında aranır.
/// Kuyruk doluysa `try_send` başarısız olur — çağıran bekletilmez.
pub fn spawn_sender(
    endpoint: String,
    server_name: String,
    config: Arc<ClientConfig>,
) -> Result<mpsc::Sender<Message>> {
    let name = ServerName::try_from(server_name)?;
    let (tx, mut rx) = mpsc::channel::<Message>(QUEUE);
    tokio::spawn(async move {
        let connector = TlsConnector::from(config);
        let mut conn: Option<TlsStream<TcpStream>> = None;
        let mut backoff = Duration::from_secs(1);
        while let Some(msg) = rx.recv().await {
            let mut line = match serde_json::to_vec(&msg) {
                Ok(l) => l,
                Err(e) => {
                    warn!("mesaj kodlanamadı: {e}");
                    continue;
                }
            };
            line.push(b'\n');
            loop {
                if conn.is_none() {
                    match tokio::time::timeout(
                        IO_TIMEOUT,
                        connect(&connector, &endpoint, name.clone()),
                    )
                    .await
                    {
                        Ok(Ok(c)) => {
                            conn = Some(c);
                            backoff = Duration::from_secs(1);
                        }
                        other => {
                            let why = match other {
                                Ok(Err(e)) => e.to_string(),
                                _ => "zaman aşımı".into(),
                            };
                            warn!("L2 ({endpoint}) bağlanılamadı: {why}");
                            tokio::time::sleep(backoff).await;
                            backoff = (backoff * 2).min(MAX_BACKOFF);
                            continue;
                        }
                    }
                }
                let Some(c) = conn.as_mut() else { continue };
                let written = tokio::time::timeout(IO_TIMEOUT, async {
                    c.write_all(&line).await?;
                    c.flush().await
                })
                .await;
                if matches!(written, Ok(Ok(()))) {
                    break;
                }
                warn!("L2 ({endpoint}) yazılamadı, yeniden bağlanılacak");
                conn = None;
            }
        }
    });
    Ok(tx)
}

async fn connect(
    connector: &TlsConnector,
    endpoint: &str,
    name: ServerName<'static>,
) -> Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(endpoint).await?;
    Ok(connector.connect(name, tcp).await?)
}
