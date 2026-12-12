//! GhostClock fabric olay toplayıcısı (syslog -> L2 korelasyonu).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use ghostclock_fabric::collector;
use ghostclock_fabric::config::{validate_kind, Config};
use ghostclock_fabric::rules::Classifier;
use ghostclock_link::{client_config, send_once, spawn_sender, ClientConfig};
use ghostclock_link::{FabricEvent, Message, TlsPaths};
use metrics_exporter_prometheus::PrometheusBuilder;
use tokio::net::UdpSocket;
use tracing::{info, warn};

const SEND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[command(name = "ghostclock-fabric", version)]
struct Cli {
    #[arg(
        short,
        long,
        global = true,
        default_value = "/etc/ghostclock/fabric.toml"
    )]
    config: PathBuf,
    /// Config'i ve TLS dosyalarını doğrula ve çık.
    #[arg(long, global = true)]
    check: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Syslog dinle ve olayları ilet (varsayılan).
    Run,
    /// Tek bir fabric olayı gönder ve çık (değişiklik sistemleri, betikler).
    Send {
        /// Korelasyon topolojisindeki switch kimliği.
        #[arg(long)]
        switch: String,
        /// Olay türü: [a-z0-9-], en çok 32 karakter.
        #[arg(long)]
        kind: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let cfg = load(&cli.config)?;
    let tls = TlsPaths {
        ca: cfg.l2.ca.clone(),
        cert: cfg.l2.cert.clone(),
        key: cfg.l2.key.clone(),
    };
    let tls = client_config(&tls).context("L2 TLS")?;
    if cli.check {
        info!("config OK");
        return Ok(());
    }
    match cli.command.unwrap_or(Command::Run) {
        Command::Run => run(cfg, tls).await,
        Command::Send { switch, kind } => send(cfg, tls, switch, kind).await,
    }
}

fn load(path: &Path) -> Result<Config> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("config okunamadı: {}", path.display()))?;
    Config::parse(&text)
}

async fn send(cfg: Config, tls: Arc<ClientConfig>, switch: String, kind: String) -> Result<()> {
    ensure!(!switch.trim().is_empty(), "--switch boş olamaz");
    validate_kind(&kind)?;
    if !cfg.switches.iter().any(|s| s.id == switch) {
        warn!("'{switch}' bu config'deki switch listesinde yok; yine de gönderiliyor");
    }
    let message = Message::Fabric(FabricEvent {
        source: cfg.source,
        switch,
        kind,
    });
    send_once(
        &cfg.l2.endpoint,
        &cfg.l2.server_name,
        tls,
        &message,
        SEND_TIMEOUT,
    )
    .await?;
    info!("olay gönderildi");
    Ok(())
}

async fn run(cfg: Config, tls: Arc<ClientConfig>) -> Result<()> {
    if let Some(addr) = &cfg.prometheus_listen {
        PrometheusBuilder::new()
            .with_http_listener(addr.parse::<std::net::SocketAddr>()?)
            .install()
            .map_err(|e| anyhow::anyhow!("prometheus exporter: {e}"))?;
    }
    let sock = UdpSocket::bind(&cfg.listen_syslog)
        .await
        .with_context(|| format!("dinlenemedi: {}", cfg.listen_syslog))?;
    let classifier = Classifier::new(&cfg);
    let tx = spawn_sender(cfg.l2.endpoint, cfg.l2.server_name, tls)?;
    info!("syslog dinleniyor: {}", cfg.listen_syslog);
    tokio::select! {
        result = collector::run(sock, classifier, cfg.source, tx) => result,
        result = shutdown_signal() => result,
    }
}

/// systemd SIGTERM gönderir; etkileşimli kullanımda Ctrl-C.
#[cfg(unix)]
async fn shutdown_signal() -> Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).context("SIGTERM dinlenemedi")?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result.context("Ctrl-C dinlenemedi")?,
        _ = term.recv() => {}
    }
    Ok(())
}

#[cfg(not(unix))]
async fn shutdown_signal() -> Result<()> {
    tokio::signal::ctrl_c().await.context("Ctrl-C dinlenemedi")
}
