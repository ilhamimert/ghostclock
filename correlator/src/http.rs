//! Küçük HTTP/1.1 POST istemcisi (webhook ve OTLP/HTTP için).
//!
//! BİLİNÇLİ OLARAK YOK: yönlendirme (redirect) izleme, proxy desteği,
//! keep-alive. Her istek yeni bir bağlantıdır; yanıtın yalnız durum satırı
//! okunur. `https` için CA paketi zorunludur (sistem kök deposu kullanılmaz).

use std::fs::File;
use std::io::BufReader;
use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Durum satırı için okunacak en fazla bayt.
const MAX_STATUS_LINE: usize = 8 * 1024;
const FIRST_BACKOFF: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

fn default_port(https: bool) -> u16 {
    if https {
        443
    } else {
        80
    }
}

/// `host[:port]` veya `[v6][:port]` ayrıştırır.
fn split_authority(authority: &str) -> Result<(&str, Option<&str>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').context("URL: ']' eksik")?;
        host.parse::<Ipv6Addr>()
            .context("URL: geçersiz IPv6 adresi")?;
        if after.is_empty() {
            return Ok((host, None));
        }
        let port = after
            .strip_prefix(':')
            .context("URL: ']' sonrası geçersiz")?;
        return Ok((host, Some(port)));
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    ensure!(
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)),
        "URL: sunucu adı boş veya geçersiz"
    );
    Ok((host, port))
}

fn parse_port(text: &str) -> Result<u16> {
    ensure!(
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()),
        "URL: geçersiz port"
    );
    let port: u16 = text.parse().context("URL: port aralık dışı")?;
    ensure!(port != 0, "URL: port 0 olamaz");
    Ok(port)
}

impl Endpoint {
    /// Hata iletileri URL'yi İÇERMEZ: webhook yolu gizli belirteç taşıyabilir.
    pub fn parse(url: &str) -> Result<Self> {
        ensure!(
            url.bytes().all(|b| b.is_ascii_graphic()),
            "URL boşluk, denetim veya ASCII dışı karakter içeremez"
        );
        let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            bail!("URL http:// veya https:// ile başlamalı");
        };
        ensure!(!rest.contains('#'), "URL '#' içeremez");
        let cut = rest.find(&['/', '?'][..]).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(cut);
        ensure!(!authority.contains('@'), "URL'de kullanıcı bilgisi olamaz");
        let (host, port) = split_authority(authority)?;
        let port = match port {
            Some(p) => parse_port(p)?,
            None => default_port(https),
        };
        let path = if tail.starts_with('/') {
            tail.to_owned()
        } else {
            format!("/{tail}")
        };
        Ok(Self {
            https,
            host: host.to_owned(),
            port,
            path,
        })
    }

    /// `Host` başlığı: varsayılan port yazılmaz, IPv6 köşeli parantez alır.
    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port(self.https) {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Yol `suffix` ile bitmiyorsa ekler (OTLP `/v1/logs`); sorgu kısmı korunur.
    pub fn with_path_suffix(&self, suffix: &str) -> Self {
        let cut = self.path.find('?').unwrap_or(self.path.len());
        let (path, query) = self.path.split_at(cut);
        let path = if path.ends_with(suffix) {
            path.to_owned()
        } else {
            format!("{}{suffix}", path.trim_end_matches('/'))
        };
        Self {
            path: format!("{path}{query}"),
            ..self.clone()
        }
    }
}

fn connector(ca: &Path) -> Result<TlsConnector> {
    let file = File::open(ca).with_context(|| format!("CA açılamadı: {}", ca.display()))?;
    let mut roots = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut BufReader::new(file)) {
        roots.add(cert.context("CA PEM bozuk")?)?;
    }
    ensure!(!roots.is_empty(), "CA dosyasında sertifika yok");
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Başlık enjeksiyonuna karşı: ad yalnız `[A-Za-z0-9_-]`, değerde CR/LF/NUL yok.
fn check_header(name: &str, value: &str) -> Result<()> {
    let name_ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ensure!(name_ok, "geçersiz HTTP başlık adı");
    ensure!(
        !value.contains(&['\r', '\n', '\0'][..]),
        "HTTP başlık değeri satır sonu içeremez: {name}"
    );
    Ok(())
}

fn build_request(ep: &Endpoint, headers: &[(String, String)], body: &[u8]) -> Result<Vec<u8>> {
    let mut head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\nUser-Agent: ghostclock/{}\r\n",
        ep.path,
        ep.host_header(),
        body.len(),
        env!("CARGO_PKG_VERSION"),
    );
    for (name, value) in headers {
        check_header(name, value)?;
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut request = head.into_bytes();
    request.extend_from_slice(body);
    Ok(request)
}

fn parse_status(line: &[u8]) -> Result<u16> {
    let line = std::str::from_utf8(line).context("HTTP durum satırı okunamadı")?;
    let mut parts = line.split(' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    ensure!(
        version.starts_with("HTTP/1.")
            && code.len() == 3
            && code.bytes().all(|b| b.is_ascii_digit()),
        "geçersiz HTTP durum satırı"
    );
    code.parse().context("geçersiz HTTP durum kodu")
}

/// İsteği yazar, yanıtın durum kodunu okur (düz ve TLS akışları için ortak).
async fn exchange<S>(mut stream: S, request: &[u8]) -> Result<u16>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request).await?;
    stream.flush().await?;
    let mut data = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        if let Some(end) = data.windows(2).position(|w| w == b"\r\n") {
            return parse_status(data.get(..end).unwrap_or_default());
        }
        ensure!(data.len() < MAX_STATUS_LINE, "HTTP durum satırı çok uzun");
        let n = stream.read(&mut chunk).await?;
        ensure!(n > 0, "sunucu yanıt vermeden bağlantıyı kapattı");
        data.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
}

pub struct HttpClient {
    tls: Option<TlsConnector>,
    timeout: Duration,
}

impl HttpClient {
    /// `https` uç noktası `ca` ister; `http` için `ca` yok sayılır.
    pub fn new(ep: &Endpoint, ca: Option<&Path>, timeout: Duration) -> Result<Self> {
        let tls = if ep.https {
            Some(connector(
                ca.context("https uç noktası için `ca` zorunlu")?,
            )?)
        } else {
            None
        };
        Ok(Self { tls, timeout })
    }

    /// Tek istek; durum kodunu döndürür. Tüm çağrı `timeout` ile sınırlıdır.
    pub async fn post(
        &self,
        ep: &Endpoint,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<u16> {
        self.send(ep, &build_request(ep, headers, body)?).await
    }

    async fn send(&self, ep: &Endpoint, request: &[u8]) -> Result<u16> {
        tokio::time::timeout(self.timeout, self.connect_and_exchange(ep, request))
            .await
            .context("HTTP zaman aşımı")?
    }

    async fn connect_and_exchange(&self, ep: &Endpoint, request: &[u8]) -> Result<u16> {
        let tcp = TcpStream::connect((ep.host.as_str(), ep.port))
            .await
            .context("bağlanılamadı")?;
        if !ep.https {
            return exchange(tcp, request).await;
        }
        let tls = self.tls.as_ref().context("istemci TLS için kurulmamış")?;
        let name = ServerName::try_from(ep.host.clone()).context("geçersiz TLS sunucu adı")?;
        let stream = tls.connect(name, tcp).await.context("TLS el sıkışma")?;
        exchange(stream, request).await
    }
}

/// Yeniden denemeye değer durum kodları.
pub fn retryable(status: u16) -> bool {
    matches!(status, 408 | 429 | 500..=599)
}

/// En çok `attempts` deneme; aralar 1 s, 2 s, 4 s ... Bağlantı/IO hataları ve
/// [`retryable`] kodlar yinelenir. Son denemenin sonucu aynen döner.
pub async fn post_with_retry(
    client: &HttpClient,
    ep: &Endpoint,
    headers: &[(String, String)],
    body: &[u8],
    attempts: u32,
) -> Result<u16> {
    let request = build_request(ep, headers, body)?;
    let mut backoff = FIRST_BACKOFF;
    let mut attempt = 1;
    loop {
        let result = client.send(ep, &request).await;
        let done = matches!(&result, Ok(status) if !retryable(*status));
        if done || attempt >= attempts {
            return result;
        }
        tokio::time::sleep(backoff).await;
        backoff = backoff.saturating_mul(2);
        attempt += 1;
    }
}
