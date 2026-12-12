//! Node tarafı: sınırlı kuyruk + yeniden bağlanan gönderici. Korelasyon
//! sunucusu yoksa ajan etkilenmez; en eski olmayan fazlalık atılır.
//! Betikler ve değişiklik sistemleri için ayrıca tek seferlik [`send_once`].

use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
            let line = match encode(&msg) {
                Ok(l) => l,
                Err(e) => {
                    warn!("{e:#}");
                    continue;
                }
            };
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

/// Tek iletiyi yeni bir bağlantıyla gönderir: bağlan, bir satır yaz, TLS'i
/// düzgün kapat (close_notify) ve sunucu bağlantıyı kapatana kadar bekle.
/// `timeout` tüm işlemin üst sınırıdır.
///
/// Protokolde uygulama düzeyinde onay yoktur. Reddedilen sertifika hata döner;
/// ancak sunucunun kimlik uyuşmazlığı (SAN) yüzünden iletiyi atması
/// istemciden görülemez — `Ok` "işlendi" demek değildir.
pub async fn send_once(
    endpoint: &str,
    server_name: &str,
    config: Arc<ClientConfig>,
    msg: &Message,
    timeout: Duration,
) -> Result<()> {
    let name = ServerName::try_from(server_name.to_owned())
        .with_context(|| format!("geçersiz sunucu adı: {server_name}"))?;
    let line = encode(msg)?;
    let connector = TlsConnector::from(config);
    tokio::time::timeout(timeout, deliver(&connector, endpoint, name, &line))
        .await
        .with_context(|| format!("L2 ({endpoint}) gönderimi zaman aşımına uğradı"))?
}

async fn deliver(
    connector: &TlsConnector,
    endpoint: &str,
    name: ServerName<'static>,
    line: &[u8],
) -> Result<()> {
    let mut conn = connect(connector, endpoint, name)
        .await
        .with_context(|| format!("L2 ({endpoint}) bağlanılamadı"))?;
    conn.write_all(line).await.context("ileti yazılamadı")?;
    conn.flush().await.context("ileti yazılamadı")?;
    conn.shutdown().await.context("TLS kapatılamadı")?;
    drain(&mut conn).await
}

/// Sunucu kapatana kadar okur. Okunmamış veri (TLS 1.3 oturum biletleri)
/// varken soketi bırakmak RST üretir ve sunucu iletiyi kaybedebilir; ayrıca
/// sertifika reddi (TLS alert) ancak okurken görülür.
async fn drain(conn: &mut TlsStream<TcpStream>) -> Result<()> {
    let mut sink = [0u8; 256];
    loop {
        match conn.read(&mut sink).await {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            // Sunucu close_notify göndermeden kapatır; bu beklenen durumdur.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e).context("sunucu bağlantıyı hata ile kapattı"),
        }
    }
}

fn encode(msg: &Message) -> Result<Vec<u8>> {
    let mut line = serde_json::to_vec(msg).context("mesaj kodlanamadı")?;
    line.push(b'\n');
    Ok(line)
}

async fn connect(
    connector: &TlsConnector,
    endpoint: &str,
    name: ServerName<'static>,
) -> Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(endpoint).await?;
    Ok(connector.connect(name, tcp).await?)
}
