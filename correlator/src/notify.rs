//! Kuzey yönü webhook (opt-in). Yalnız BİLDİRİR; hiçbir cihaza komut gitmez.
//! Ayrıntı ve imza doğrulama: `docs/northbound.md`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use metrics::counter;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::advisor::Recommendation;
use crate::engine::Incident;
use crate::hmac::{hex, hmac_sha256};
use crate::http::{post_with_retry, Endpoint, HttpClient};

const QUEUE: usize = 256;
const ATTEMPTS: u32 = 4;
const SENT: &str = "ghostclock_notify_sent_total";
const FAILURES: &str = "ghostclock_notify_failures_total";
const DROPPED: &str = "ghostclock_notify_dropped_total";

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Opened,
    Updated,
    Resolved,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::Opened => "opened",
            ChangeKind::Updated => "updated",
            ChangeKind::Resolved => "resolved",
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
pub struct WebhookCfg {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub ca: Option<PathBuf>,
    #[serde(default)]
    pub hmac_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub authorization_file: Option<PathBuf>,
    #[serde(default = "all_events")]
    pub events: Vec<ChangeKind>,
    #[serde(default)]
    pub include_suppressed: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn all_events() -> Vec<ChangeKind> {
    vec![
        ChangeKind::Opened,
        ChangeKind::Updated,
        ChangeKind::Resolved,
    ]
}

fn default_timeout_ms() -> u64 {
    5000
}

#[derive(Clone, Debug, Serialize)]
pub struct Notification {
    pub change: ChangeKind,
    pub ts_unix_ms: u64,
    pub incident: Incident,
    pub recommendation: Option<Recommendation>,
}

pub fn payload(n: &Notification) -> Value {
    json!({
        "schema": "ghostclock.incident.v1",
        "sent_unix_ms": n.ts_unix_ms,
        "change": n.change,
        "incident": n.incident,
        "recommendation": n.recommendation,
    })
}

/// `sha256=<hex(HMAC(secret, "{ts}.{gövde}"))>`
pub fn signature(secret: &[u8], ts_unix_ms: u64, body: &[u8]) -> String {
    let mut msg = format!("{ts_unix_ms}.").into_bytes();
    msg.extend_from_slice(body);
    format!("sha256={}", hex(&hmac_sha256(secret, &msg)))
}

pub fn wants(cfg: &WebhookCfg, n: &Notification) -> bool {
    cfg.events.contains(&n.change) && (cfg.include_suppressed || !n.incident.suppressed)
}

/// Gizli dosyayı okur; sondaki tek satır sonu atılır, başka CR/LF kabul edilmez.
fn secret_line(path: &Path) -> Result<String> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("okunamadı: {}", path.display()))?;
    let line = text.strip_suffix('\n').unwrap_or(&text);
    let line = line.strip_suffix('\r').unwrap_or(line);
    ensure!(!line.is_empty(), "dosya boş: {}", path.display());
    ensure!(
        !line.contains(&['\r', '\n'][..]),
        "dosya tek satır olmalı: {}",
        path.display()
    );
    Ok(line.to_owned())
}

/// Bir webhook'un çalışma zamanı hali.
struct Target {
    name: String,
    endpoint: Endpoint,
    client: HttpClient,
    secret: Option<String>,
    authorization: Option<String>,
}

impl Target {
    fn load(cfg: &WebhookCfg) -> Result<Self> {
        ensure!(!cfg.events.is_empty(), "events boş olamaz");
        ensure!(cfg.timeout_ms > 0, "timeout_ms pozitif olmalı");
        let endpoint = Endpoint::parse(&cfg.url)?;
        let timeout = Duration::from_millis(cfg.timeout_ms);
        let read = |path: &Option<PathBuf>| path.as_deref().map(secret_line).transpose();
        Ok(Self {
            name: cfg.name.clone(),
            client: HttpClient::new(&endpoint, cfg.ca.as_deref(), timeout)?,
            endpoint,
            secret: read(&cfg.hmac_secret_file)?,
            authorization: read(&cfg.authorization_file)?,
        })
    }

    fn headers(&self, n: &Notification, body: &[u8]) -> Vec<(String, String)> {
        let header = |name: &str, value: String| (name.to_owned(), value);
        let mut headers = vec![
            header(
                "X-GhostClock-Event",
                format!("incident.{}", n.change.as_str()),
            ),
            header("X-GhostClock-Timestamp", n.ts_unix_ms.to_string()),
        ];
        if let Some(secret) = &self.secret {
            let sig = signature(secret.as_bytes(), n.ts_unix_ms, body);
            headers.push(header("X-GhostClock-Signature", sig));
        }
        if let Some(auth) = &self.authorization {
            headers.push(header("Authorization", auth.clone()));
        }
        headers
    }

    /// Günlüğe yalnız webhook adı yazılır (URL gizli belirteç taşıyabilir).
    async fn deliver(&self, n: &Notification) {
        let body = payload(n).to_string().into_bytes();
        let headers = self.headers(n, &body);
        let result = post_with_retry(&self.client, &self.endpoint, &headers, &body, ATTEMPTS).await;
        let why = match result {
            Ok(200..=299) => {
                counter!(SENT, "webhook" => self.name.clone()).increment(1);
                return;
            }
            Ok(status) => format!("HTTP {status}"),
            Err(e) => format!("{e:#}"),
        };
        counter!(FAILURES, "webhook" => self.name.clone()).increment(1);
        warn!(
            "webhook '{}' teslim edilemedi (olay #{}): {why}",
            self.name, n.incident.id
        );
    }
}

struct Hook {
    cfg: WebhookCfg,
    tx: mpsc::Sender<Notification>,
    /// Bu alıcıya bildirilmiş açık olaylar: kapanışları bastırılmış olsa da iletilir.
    announced: Mutex<HashSet<u64>>,
    worker: JoinHandle<()>,
}

impl Hook {
    fn spawn(cfg: WebhookCfg, target: Target) -> Self {
        for name in [SENT, FAILURES, DROPPED] {
            counter!(name, "webhook" => target.name.clone()).increment(0);
        }
        let (tx, mut rx) = mpsc::channel::<Notification>(QUEUE);
        let worker = tokio::spawn(async move {
            while let Some(n) = rx.recv().await {
                target.deliver(&n).await;
            }
        });
        Self {
            cfg,
            tx,
            announced: Mutex::new(HashSet::new()),
            worker,
        }
    }

    fn publish(&self, n: &Notification) {
        let mut announced = self
            .announced
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let id = n.incident.id;
        let resolved = n.change == ChangeKind::Resolved;
        let closes_known = resolved && announced.remove(&id) && self.cfg.events.contains(&n.change);
        if !closes_known && !wants(&self.cfg, n) {
            return;
        }
        if self.tx.try_send(n.clone()).is_err() {
            counter!(DROPPED, "webhook" => self.cfg.name.clone()).increment(1);
            warn!("webhook '{}' kuyruğu dolu; bildirim atıldı", self.cfg.name);
        } else if !resolved {
            announced.insert(id);
        }
    }
}

/// Kanalları kapatılmış işçileri ortak bir süre sınırıyla bekler.
pub(crate) async fn join_within(workers: Vec<JoinHandle<()>>, grace: Duration) {
    let deadline = tokio::time::Instant::now() + grace;
    for mut worker in workers {
        match tokio::time::timeout_at(deadline, &mut worker).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!("gönderim görevi hata ile bitti: {e}"),
            Err(_) => {
                warn!("kapanış süresi doldu; kuyrukta kalan bildirimler gönderilmedi");
                worker.abort();
            }
        }
    }
}

pub struct Notifier {
    hooks: Vec<Hook>,
}

impl Notifier {
    fn load(cfgs: &[WebhookCfg]) -> Result<Vec<Target>> {
        let mut names = HashSet::new();
        cfgs.iter()
            .map(|c| {
                ensure!(!c.name.is_empty(), "webhook adı boş olamaz");
                ensure!(names.insert(&c.name), "webhook adı tekrarlı: {}", c.name);
                Target::load(c).with_context(|| format!("webhook '{}'", c.name))
            })
            .collect()
    }

    /// URL, CA ve gizli dosyalar dahil denetler (bağlantı KURMAZ).
    pub fn validate(cfgs: &[WebhookCfg]) -> Result<()> {
        Self::load(cfgs).map(drop)
    }

    /// Tokio çalışma zamanı içinde çağrılmalı.
    pub fn start(cfgs: &[WebhookCfg]) -> Result<Self> {
        let targets = Self::load(cfgs)?;
        let hooks = cfgs
            .iter()
            .zip(targets)
            .map(|(cfg, target)| Hook::spawn(cfg.clone(), target))
            .collect();
        Ok(Self { hooks })
    }

    /// Beklemez: kuyruk doluysa bildirim sayılarak atılır.
    pub fn publish(&self, n: &Notification) {
        self.hooks.iter().for_each(|h| h.publish(n));
    }

    pub async fn shutdown(self, grace: Duration) {
        let workers = self.hooks.into_iter().map(|h| h.worker).collect();
        join_within(workers, grace).await;
    }
}
