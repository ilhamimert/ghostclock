//! GhostClock node ajanı.
//!
//! Akış (mimari §4.1):
//!   eBPF/TC probe ─┐
//!   RX timestamp  ─┤
//!   ptp4l Tier 0  ─┼─► LegPipeline (füzyon + durum) ─► Exporter / L2
//!   ptp4l Tier 2  ─┘

// Saf mantık `ghostclock-core`'da; burada yalnız OS/eBPF'e bağımlı glue.
mod agent;
mod export;
mod hwts;
mod ptp4l_client;
mod sources;
mod tc;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
use ghostclock_core::config::{Config, Mode};
use ghostclock_core::event::HealthEvent;
use ghostclock_link::{client_config, spawn_sender, Message, TlsPaths};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::agent::Agent;
use crate::export::Exporter;

const TICK_PERIOD: Duration = Duration::from_millis(500);
/// PDV yüzdeliği için pencerede yeterli paket birikmeli.
const RTP_PERIOD: Duration = Duration::from_secs(1);
const MIN_CALIBRATION_SAMPLES: usize = 120;
/// L2'ye canlılık raporu aralığı (geçişler hemen gönderilir).
const HEARTBEAT_PERIOD: Duration = Duration::from_secs(2);

#[derive(Parser)]
#[command(name = "ghostclockd", version)]
struct Cli {
    /// TOML config yolu.
    #[arg(short, long, default_value = "/etc/ghostclock/ghostclock.toml")]
    config: PathBuf,
    /// Config'i doğrula ve çık.
    #[arg(long)]
    check: bool,
    /// Baseline topla, sonunda eşik önerisini bu dosyaya yaz ve çık.
    #[arg(long, value_name = "DOSYA")]
    calibrate: Option<PathBuf>,
    /// Kalibrasyon süresi (saniye). Varsayılan 72 saat (mimari §7.1).
    #[arg(long, default_value_t = 259_200)]
    duration_secs: u64,
    /// Eşik çarpanı: max(zemin, p99.9 × k).
    #[arg(long, default_value_t = 1.5)]
    calibrate_k: f64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let cfg = Config::load(&cli.config)
        .with_context(|| format!("config yüklenemedi: {}", cli.config.display()))?;
    if cli.check {
        info!(
            "config OK: node={} ifaces={}",
            cfg.node_id,
            cfg.interfaces.len()
        );
        return Ok(());
    }
    info!(
        "GhostClock başlıyor — node={} mode={:?} domains={:?}",
        cfg.node_id, cfg.mode, cfg.ptp_domains
    );

    let exporter = Exporter::start(&cfg.export.prometheus_listen).context("Prometheus exporter")?;
    let mut probe = tc::Probe::load_and_attach(&cfg).context("eBPF probe attach")?;
    let mut agent = Agent::new(&cfg, exporter)?;
    let l2 = l2_sender(&cfg)?;
    let mut last_heartbeat = Instant::now();

    let poll_period = Duration::from_secs_f64(1.0 / cfg.ptp4l.poll_hz.max(0.1));
    let started = Instant::now();
    let mut last_poll: Option<Instant> = None;
    let mut last_tick = Instant::now();
    let mut last_rtp = Instant::now();
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    loop {
        let mut events = Vec::new();
        if let Err(e) = probe.poll(50, |ev| events.push(ev)) {
            warn!("probe.poll: {e:#}");
        }
        agent.handle_events(&events);

        if last_rtp.elapsed() >= RTP_PERIOD {
            last_rtp = Instant::now();
            let mut flushes = Vec::new();
            match probe.drain_rtp(|ev| flushes.push(ev)) {
                Ok(()) => agent.handle_rtp(&flushes),
                Err(e) => warn!("probe.drain_rtp: {e:#}"),
            }
        }

        if last_poll.map_or(true, |t| t.elapsed() >= poll_period) {
            last_poll = Some(Instant::now());
            agent.poll_ptp4l();
        }

        if last_tick.elapsed() >= TICK_PERIOD {
            last_tick = Instant::now();
            let events = agent.tick();
            if let Some(tx) = &l2 {
                let heartbeat = last_heartbeat.elapsed() >= HEARTBEAT_PERIOD;
                if heartbeat {
                    last_heartbeat = Instant::now();
                }
                send(tx, events, heartbeat);
            }
        }

        if cli.calibrate.is_some() && started.elapsed() >= Duration::from_secs(cli.duration_secs) {
            break;
        }

        tokio::select! {
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
    }

    info!("kapanıyor");
    if let Some(path) = &cli.calibrate {
        let report = agent.calibration_report(
            cfg.thresholds.degraded_offset_ns,
            cli.calibrate_k,
            MIN_CALIBRATION_SAMPLES,
        );
        std::fs::write(path, report)
            .with_context(|| format!("kalibrasyon yazılamadı: {}", path.display()))?;
        info!("kalibrasyon önerisi: {}", path.display());
    }
    probe.detach();
    Ok(())
}

fn l2_sender(cfg: &Config) -> Result<Option<mpsc::Sender<Message>>> {
    let Some(l2) = cfg
        .export
        .l2
        .as_ref()
        .filter(|_| cfg.mode == Mode::Advisory)
    else {
        return Ok(None);
    };
    let tls = TlsPaths {
        ca: l2.ca.clone(),
        cert: l2.cert.clone(),
        key: l2.key.clone(),
    };
    let tls = client_config(&tls).context("L2 TLS")?;
    spawn_sender(l2.endpoint.clone(), l2.server_name.clone(), tls).map(Some)
}

/// Durum geçişleri (kanıtlı olaylar) hep, diğerleri canlılık turunda gider.
fn send(tx: &mpsc::Sender<Message>, events: Vec<HealthEvent>, heartbeat: bool) {
    for event in events {
        if (heartbeat || !event.evidence.is_empty()) && tx.try_send(Message::Health(event)).is_err()
        {
            warn!("L2 kuyruğu dolu — olay atıldı");
        }
    }
}
