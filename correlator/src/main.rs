//! GhostClock L2 korelasyon servisi.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::Parser;
use ghostclock_correlator::advisor::{Advisor, Recommendation};
use ghostclock_correlator::audit::{verify, AuditLog};
use ghostclock_correlator::config::Config;
use ghostclock_correlator::engine::{Change, Engine, Incident};
use ghostclock_correlator::notify::{ChangeKind, Notification, Notifier};
use ghostclock_correlator::otlp::OtlpExporter;
use ghostclock_link::{serve, server_config, Message};
use metrics::{counter, gauge};
use metrics_exporter_prometheus::PrometheusBuilder;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::rustls::ServerConfig;
use tracing::{error, info, warn};

/// Aynı anda gelen node raporları tek olayda toplansın diye kısa bekleme.
const EVALUATE_PERIOD: Duration = Duration::from_secs(1);
/// Kapanışta bildirim kuyruklarının boşalması için tanınan süre.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(name = "ghostclock-correlator", version)]
struct Cli {
    #[arg(short, long, default_value = "/etc/ghostclock/correlator.toml")]
    config: PathBuf,
    /// Config'i doğrula ve çık.
    #[arg(long)]
    check: bool,
    /// Denetim kaydının özet zincirini doğrula ve çık.
    #[arg(long, value_name = "DOSYA")]
    verify_audit: Option<PathBuf>,
}

#[derive(Serialize)]
struct Record<'a> {
    change: ChangeKind,
    incident: &'a Incident,
    recommendation: Option<Recommendation>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    if let Some(path) = &cli.verify_audit {
        verify(path)?;
        info!("denetim kaydı sağlam: {}", path.display());
        return Ok(());
    }
    let cfg = load(&cli.config)?;
    let tls = server_config(&cfg.tls).context("TLS")?;
    if cli.check {
        check_outputs(&cfg)?;
        info!("config OK");
        return Ok(());
    }
    run(cfg, tls).await
}

fn load(path: &Path) -> Result<Config> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("config okunamadı: {}", path.display()))?;
    Config::parse(&text)
}

/// `--check`: gizli dosyalar ve CA'lar dahil dışa bildirim ayarları.
fn check_outputs(cfg: &Config) -> Result<()> {
    Notifier::validate(&cfg.notify.webhooks)?;
    if let Some(otlp) = &cfg.otlp {
        OtlpExporter::validate(otlp)?;
    }
    cfg.maintenance_windows().map(drop)
}

async fn run(cfg: Config, tls: Arc<ServerConfig>) -> Result<()> {
    PrometheusBuilder::new()
        .with_http_listener(cfg.prometheus_listen.parse::<std::net::SocketAddr>()?)
        .install()
        .map_err(|e| anyhow::anyhow!("prometheus exporter: {e}"))?;
    let windows = cfg.maintenance_windows()?;
    let mut outputs = Outputs {
        audit: AuditLog::open(&cfg.audit_log)?,
        advisor: Advisor::new(cfg.policy),
        notifier: Notifier::start(&cfg.notify.webhooks)?,
        otlp: cfg.otlp.as_ref().map(OtlpExporter::start).transpose()?,
    };
    // Sinyal işleyicisi, dinleme başlamadan ÖNCE kaydedilir.
    let shutdown = shutdown_signal()?;
    tokio::pin!(shutdown);
    let listener = TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("dinlenemedi: {}", cfg.listen))?;
    let (tx, mut rx) = mpsc::channel(4096);
    tokio::spawn(serve(listener, tls, tx));
    info!("korelasyon dinliyor: {}", cfg.listen);

    let mut engine = Engine::new(cfg.topology);
    engine.set_maintenance(windows);
    let mut ticker = tokio::time::interval(EVALUATE_PERIOD);
    loop {
        tokio::select! {
            Some(msg) = rx.recv() => ingest(&mut engine, &cfg.fabric_sources, msg),
            _ = ticker.tick() => evaluate(&mut engine, &mut outputs)?,
            _ = &mut shutdown => break,
        }
    }
    info!("kapanıyor: bildirim kuyrukları boşaltılıyor");
    outputs.shutdown().await;
    Ok(())
}

/// SIGTERM (systemd) veya ctrl-c.
fn shutdown_signal() -> Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("SIGTERM işleyicisi kurulamadı")?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        #[cfg(not(unix))]
        if let Err(e) = tokio::signal::ctrl_c().await {
            warn!("ctrl-c dinlenemedi: {e}");
        }
    })
}

fn ingest(engine: &mut Engine, fabric_sources: &[String], msg: Message) {
    match msg {
        Message::Health(e) => engine.ingest(e, Instant::now()),
        Message::Fabric(f) if fabric_sources.contains(&f.source) => {
            info!("fabric olayı: {} {} ({})", f.switch, f.kind, f.source);
            counter!("ghostclock_fabric_events_total", "source" => f.source.clone()).increment(1);
            engine.ingest_fabric(f, Instant::now());
        }
        Message::Fabric(f) => warn!("yetkisiz fabric kaynağı: {}", f.source),
    }
}

fn evaluate(engine: &mut Engine, outputs: &mut Outputs) -> Result<()> {
    for change in engine.evaluate(Instant::now()) {
        outputs.record(&change)?;
    }
    let suppressed = engine.open_incidents().filter(|i| i.suppressed).count();
    let open = engine.open_incidents().count() - suppressed;
    gauge!("ghostclock_incidents_open").set(open as f64);
    gauge!("ghostclock_incidents_suppressed").set(suppressed as f64);
    Ok(())
}

struct Outputs {
    audit: AuditLog,
    advisor: Advisor,
    notifier: Notifier,
    otlp: Option<OtlpExporter>,
}

impl Outputs {
    /// Günlük + denetim kaydı; bildirimler denetim kaydından SONRA yayılır.
    fn record(&mut self, change: &Change) -> Result<()> {
        let (kind, incident) = match change {
            Change::Opened(i) => (ChangeKind::Opened, i),
            Change::Updated(i) => (ChangeKind::Updated, i),
            Change::Resolved(i) => (ChangeKind::Resolved, i),
        };
        let recommendation =
            (kind != ChangeKind::Resolved).then(|| self.advisor.advise(incident, Instant::now()));
        log_change(kind, incident, recommendation.as_ref());
        let ts_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let record = Record {
            change: kind,
            incident,
            recommendation: recommendation.clone(),
        };
        self.audit.append(ts_unix_ms, &record)?;
        let notification = Notification {
            change: kind,
            ts_unix_ms,
            incident: incident.clone(),
            recommendation,
        };
        self.notifier.publish(&notification);
        if let Some(otlp) = &self.otlp {
            otlp.publish(&notification);
        }
        Ok(())
    }

    async fn shutdown(self) {
        let otlp = async {
            if let Some(otlp) = self.otlp {
                otlp.shutdown(SHUTDOWN_GRACE).await;
            }
        };
        tokio::join!(self.notifier.shutdown(SHUTDOWN_GRACE), otlp);
    }
}

fn log_change(kind: ChangeKind, incident: &Incident, recommendation: Option<&Recommendation>) {
    let line = format!(
        "olay #{} {}: {:?} @ {} (p={:.2}) etkilenen={:?}{}{}",
        incident.id,
        kind.as_str(),
        incident.suspect.kind,
        incident.suspect.location,
        incident.suspect.probability,
        incident.affected,
        incident
            .maintenance
            .as_ref()
            .map(|w| format!(" [bakım: {w}]"))
            .unwrap_or_default(),
        recommendation
            .map(|r| format!(" — öneri: {}", r.action))
            .unwrap_or_default()
    );
    if kind == ChangeKind::Opened && !incident.suppressed {
        error!("{line}");
    } else {
        info!("{line}");
    }
}
