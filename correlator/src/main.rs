//! GhostClock L2 korelasyon servisi.

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::Parser;
use ghostclock_correlator::advisor::{Advisor, Recommendation};
use ghostclock_correlator::audit::{verify, AuditLog};
use ghostclock_correlator::config::Config;
use ghostclock_correlator::engine::{Change, Engine, Incident};
use ghostclock_link::{serve, server_config, Message};
use metrics::gauge;
use metrics_exporter_prometheus::PrometheusBuilder;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

/// Aynı anda gelen node raporları tek olayda toplansın diye kısa bekleme.
const EVALUATE_PERIOD: Duration = Duration::from_secs(1);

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
    change: &'a str,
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
    let text = std::fs::read_to_string(&cli.config)
        .with_context(|| format!("config okunamadı: {}", cli.config.display()))?;
    let cfg = Config::parse(&text)?;
    let tls = server_config(&cfg.tls).context("TLS")?;
    if cli.check {
        info!("config OK");
        return Ok(());
    }

    PrometheusBuilder::new()
        .with_http_listener(cfg.prometheus_listen.parse::<std::net::SocketAddr>()?)
        .install()
        .map_err(|e| anyhow::anyhow!("prometheus exporter: {e}"))?;
    let listener = TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("dinlenemedi: {}", cfg.listen))?;
    let (tx, mut rx) = mpsc::channel(4096);
    tokio::spawn(serve(listener, tls, tx));
    info!("korelasyon dinliyor: {}", cfg.listen);

    let mut audit = AuditLog::open(&cfg.audit_log)?;
    let mut engine = Engine::new(cfg.topology);
    let mut advisor = Advisor::new(cfg.policy);
    let mut ticker = tokio::time::interval(EVALUATE_PERIOD);

    loop {
        tokio::select! {
            Some(msg) = rx.recv() => match msg {
                Message::Health(e) => engine.ingest(e, Instant::now()),
                Message::Fabric(f) if cfg.fabric_sources.contains(&f.source) => {
                    engine.ingest_fabric(f, Instant::now());
                }
                Message::Fabric(f) => warn!("yetkisiz fabric kaynağı: {}", f.source),
            },
            _ = ticker.tick() => {
                for change in engine.evaluate(Instant::now()) {
                    record(&mut audit, &mut advisor, &change)?;
                }
                gauge!("ghostclock_incidents_open")
                    .set(engine.open_incidents().filter(|i| !i.suppressed).count() as f64);
            }
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}

fn record(audit: &mut AuditLog, advisor: &mut Advisor, change: &Change) -> Result<()> {
    let (name, incident) = match change {
        Change::Opened(i) => ("opened", i),
        Change::Updated(i) => ("updated", i),
        Change::Resolved(i) => ("resolved", i),
    };
    let recommendation = (name != "resolved").then(|| advisor.advise(incident, Instant::now()));
    let line = format!(
        "olay #{} {name}: {:?} @ {} (p={:.2}) etkilenen={:?}{}",
        incident.id,
        incident.suspect.kind,
        incident.suspect.location,
        incident.suspect.probability,
        incident.affected,
        recommendation
            .as_ref()
            .map(|r| format!(" — öneri: {}", r.action))
            .unwrap_or_default()
    );
    if name == "opened" && !incident.suppressed {
        error!("{line}");
    } else {
        info!("{line}");
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    audit.append(
        ts,
        &Record {
            change: name,
            incident,
            recommendation,
        },
    )
}
