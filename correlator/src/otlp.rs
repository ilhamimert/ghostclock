//! OTLP/HTTP JSON log dışa aktarımı (`{endpoint}/v1/logs`). Eşleme tablosu:
//! `docs/northbound.md`.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{ensure, Result};
use ghostclock_core::state::HealthState;
use metrics::counter;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::http::{post_with_retry, Endpoint, HttpClient};
use crate::notify::{join_within, ChangeKind, Notification};

const QUEUE: usize = 1024;
const BATCH: usize = 100;
const FLUSH_PERIOD: Duration = Duration::from_secs(1);
const ATTEMPTS: u32 = 4;
const SENT: &str = "ghostclock_otlp_sent_records_total";
const DROPPED: &str = "ghostclock_otlp_dropped_records_total";

#[derive(Debug, Clone, Deserialize)]
pub struct OtlpCfg {
    /// Toplayıcı kökü, ör. "http://127.0.0.1:4318".
    pub endpoint: String,
    #[serde(default)]
    pub ca: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    5000
}

fn string(v: impl Into<String>) -> Value {
    json!({ "stringValue": v.into() })
}

fn boolean(v: bool) -> Value {
    json!({ "boolValue": v })
}

fn attr(key: &str, value: Value) -> Value {
    json!({ "key": key, "value": value })
}

fn severity(n: &Notification) -> (u8, &'static str) {
    if n.change == ChangeKind::Resolved || n.incident.suppressed {
        (9, "INFO")
    } else if n.incident.worst_state == HealthState::Critical {
        (17, "ERROR")
    } else {
        (13, "WARN")
    }
}

fn summary(n: &Notification, kind: &str) -> String {
    let what = match n.change {
        ChangeKind::Opened => "açıldı",
        ChangeKind::Updated => "güncellendi",
        ChangeKind::Resolved => "kapandı",
    };
    let i = &n.incident;
    format!(
        "Olay #{} {what}: {kind} @ {} ({}, {} node/bacak){}",
        i.id,
        i.suspect.location,
        i.worst_state.as_str(),
        i.affected.len(),
        if i.suppressed { " [bastırıldı]" } else { "" }
    )
}

fn attributes(n: &Notification, kind: &str) -> Vec<Value> {
    let i = &n.incident;
    let affected: Vec<Value> = i.affected.iter().map(string).collect();
    let id = json!({ "intValue": i.id.to_string() });
    let probability = json!({ "doubleValue": i.suspect.probability });
    let mut out = vec![
        attr("ghostclock.change", string(n.change.as_str())),
        attr("ghostclock.incident.id", id),
        attr("ghostclock.suspect.kind", string(kind)),
        attr("ghostclock.suspect.location", string(&i.suspect.location)),
        attr("ghostclock.suspect.probability", probability),
        attr("ghostclock.worst_state", string(i.worst_state.as_str())),
        attr("ghostclock.suppressed", boolean(i.suppressed)),
        attr(
            "ghostclock.affected",
            json!({ "arrayValue": { "values": affected } }),
        ),
    ];
    if let Some(window) = &i.maintenance {
        out.push(attr("ghostclock.maintenance", string(window)));
    }
    if let Some(r) = &n.recommendation {
        out.push(attr("ghostclock.recommendation.action", string(&r.action)));
        let eligible = boolean(r.automation_eligible);
        out.push(attr("ghostclock.automation_eligible", eligible));
    }
    out
}

/// Tek bir OTLP `LogRecord`.
pub fn log_record(n: &Notification) -> Value {
    let time = (u128::from(n.ts_unix_ms) * 1_000_000).to_string();
    let (number, text) = severity(n);
    let kind = serde_json::to_value(n.incident.suspect.kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    json!({
        "timeUnixNano": time,
        "observedTimeUnixNano": time,
        "severityNumber": number,
        "severityText": text,
        "body": string(summary(n, &kind)),
        "attributes": attributes(n, &kind),
    })
}

/// `ExportLogsServiceRequest` gövdesi.
pub fn export_request(records: Vec<Value>) -> Value {
    let version = env!("CARGO_PKG_VERSION");
    json!({
        "resourceLogs": [{
            "resource": { "attributes": [
                attr("service.name", string("ghostclock-correlator")),
                attr("service.version", string(version)),
            ]},
            "scopeLogs": [{
                "scope": { "name": "ghostclock.correlator", "version": version },
                "logRecords": records,
            }],
        }]
    })
}

struct Sink {
    endpoint: Endpoint,
    client: HttpClient,
}

impl Sink {
    fn load(cfg: &OtlpCfg) -> Result<Self> {
        ensure!(cfg.timeout_ms > 0, "otlp.timeout_ms pozitif olmalı");
        let endpoint = Endpoint::parse(&cfg.endpoint)?.with_path_suffix("/v1/logs");
        let timeout = Duration::from_millis(cfg.timeout_ms);
        let client = HttpClient::new(&endpoint, cfg.ca.as_deref(), timeout)?;
        Ok(Self { endpoint, client })
    }

    async fn send(&self, records: Vec<Value>) {
        let count = records.len() as u64;
        let body = export_request(records).to_string().into_bytes();
        let result = post_with_retry(&self.client, &self.endpoint, &[], &body, ATTEMPTS).await;
        let why = match result {
            Ok(200..=299) => return counter!(SENT).increment(count),
            Ok(status) => format!("HTTP {status}"),
            Err(e) => format!("{e:#}"),
        };
        counter!(DROPPED).increment(count);
        warn!("OTLP: {count} kayıt gönderilemedi: {why}");
    }

    /// En çok `BATCH` kayıtta veya `FLUSH_PERIOD`da bir gönderir; kanal
    /// kapanınca kalanı boşaltıp çıkar.
    async fn run(self, mut rx: mpsc::Receiver<Value>) {
        let mut batch = Vec::new();
        let mut tick = tokio::time::interval(FLUSH_PERIOD);
        loop {
            tokio::select! {
                record = rx.recv() => {
                    let Some(record) = record else { break };
                    batch.push(record);
                    if batch.len() < BATCH {
                        continue;
                    }
                }
                _ = tick.tick() => {
                    if batch.is_empty() {
                        continue;
                    }
                }
            }
            self.send(std::mem::take(&mut batch)).await;
        }
        if !batch.is_empty() {
            self.send(batch).await;
        }
    }
}

pub struct OtlpExporter {
    tx: mpsc::Sender<Value>,
    worker: JoinHandle<()>,
}

impl OtlpExporter {
    /// URL ve CA denetimi (bağlantı KURMAZ).
    pub fn validate(cfg: &OtlpCfg) -> Result<()> {
        Sink::load(cfg).map(drop)
    }

    /// Tokio çalışma zamanı içinde çağrılmalı.
    pub fn start(cfg: &OtlpCfg) -> Result<Self> {
        let sink = Sink::load(cfg)?;
        counter!(SENT).increment(0);
        counter!(DROPPED).increment(0);
        let (tx, rx) = mpsc::channel(QUEUE);
        let worker = tokio::spawn(sink.run(rx));
        Ok(Self { tx, worker })
    }

    /// Beklemez: kuyruk doluysa kayıt sayılarak atılır.
    pub fn publish(&self, n: &Notification) {
        if self.tx.try_send(log_record(n)).is_err() {
            counter!(DROPPED).increment(1);
        }
    }

    pub async fn shutdown(self, grace: Duration) {
        drop(self.tx);
        join_within(vec![self.worker], grace).await;
    }
}
