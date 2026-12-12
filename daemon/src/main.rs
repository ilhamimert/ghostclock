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
mod l2;
mod phc;
mod ptp4l_client;
mod recal;
mod record;
mod sources;
mod tc;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use clap::Parser;
use ghostclock_core::config::Config;
use ghostclock_link::Message;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::agent::Agent;
use crate::export::Exporter;

/// Derleme anında gömülü eBPF nesnesinden hesaplanır (bkz `build.rs`).
const BPF_SHA256: &str = env!("GC_BPF_SHA256");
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
    /// Gömülü eBPF nesnesinin SHA-256 özetini yaz ve çık.
    #[arg(long)]
    bpf_hash: bool,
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
    let cli = Cli::parse();
    if cli.bpf_hash {
        println!("{BPF_SHA256}");
        return Ok(());
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cfg = Config::load(&cli.config)
        .with_context(|| format!("config yüklenemedi: {}", cli.config.display()))?;
    for warning in cfg.warnings() {
        warn!("{warning}");
    }
    verify_bpf_pin(cfg.bpf_sha256.as_deref())?;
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
    run(&cli, &cfg).await
}

/// Sabitlenmiş özet gömülü nesneyle uyuşmuyorsa HİÇBİR ŞEY yüklenmeden dur.
fn verify_bpf_pin(pin: Option<&str>) -> Result<()> {
    if let Some(pin) = pin {
        ensure!(
            pin == BPF_SHA256,
            "eBPF nesne özeti uyuşmuyor: config bpf_sha256={pin}, gömülü nesne={BPF_SHA256}"
        );
    }
    Ok(())
}

async fn run(cli: &Cli, cfg: &Config) -> Result<()> {
    let mut exporter =
        Exporter::start(&cfg.export.prometheus_listen).context("Prometheus exporter")?;
    let mut probe = tc::Probe::load_and_attach(cfg).context("eBPF probe attach")?;
    exporter.set_bpf_info(&cfg.node_id, BPF_SHA256, probe.prog_info());
    let mut agent = Agent::new(cfg, exporter)?;
    let l2 = l2::sender(cfg)?;

    let mut schedule = Schedule::new(cfg);
    let started = Instant::now();
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    loop {
        schedule.step(cfg, &mut agent, &mut probe, l2.as_ref());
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
    shutdown(cli, cfg, &mut agent)?;
    probe.detach();
    Ok(())
}

/// Ana döngünün periyodik işleri.
struct Schedule {
    poll_period: Duration,
    last_poll: Option<Instant>,
    last_tick: Instant,
    last_rtp: Instant,
    last_heartbeat: Instant,
    last_recalibration: Option<Instant>,
}

impl Schedule {
    fn new(cfg: &Config) -> Self {
        Self {
            poll_period: Duration::from_secs_f64(1.0 / cfg.ptp4l.poll_hz.max(0.1)),
            last_poll: None,
            last_tick: Instant::now(),
            last_rtp: Instant::now(),
            last_heartbeat: Instant::now(),
            last_recalibration: None,
        }
    }

    fn step(
        &mut self,
        cfg: &Config,
        agent: &mut Agent,
        probe: &mut tc::Probe,
        l2: Option<&mpsc::Sender<Message>>,
    ) {
        let mut events = Vec::new();
        if let Err(e) = probe.poll(50, |ev| events.push(ev)) {
            warn!("probe.poll: {e:#}");
        }
        agent.handle_events(&events);

        if self.last_rtp.elapsed() >= RTP_PERIOD {
            self.last_rtp = Instant::now();
            let mut flushes = Vec::new();
            match probe.drain_rtp(|ev| flushes.push(ev)) {
                Ok(()) => agent.handle_rtp(&flushes),
                Err(e) => warn!("probe.drain_rtp: {e:#}"),
            }
        }
        if self
            .last_poll
            .map_or(true, |t| t.elapsed() >= self.poll_period)
        {
            self.last_poll = Some(Instant::now());
            agent.poll_ptp4l();
        }
        self.recalibrate(cfg, agent);
        if self.last_tick.elapsed() >= TICK_PERIOD {
            self.last_tick = Instant::now();
            let events = agent.tick();
            if let Some(tx) = l2 {
                let heartbeat = self.last_heartbeat.elapsed() >= HEARTBEAT_PERIOD;
                if heartbeat {
                    self.last_heartbeat = Instant::now();
                }
                l2::send(tx, events, heartbeat);
            }
        }
    }

    /// Açılışta (kayıtlı histogram hemen etkili olsun) ve her aralıkta bir.
    fn recalibrate(&mut self, cfg: &Config, agent: &mut Agent) {
        let recal = &cfg.recalibration;
        let period = Duration::from_secs(recal.interval_secs);
        let due = self
            .last_recalibration
            .map_or(true, |t| t.elapsed() >= period);
        if !recal.enabled || !due {
            return;
        }
        self.last_recalibration = Some(Instant::now());
        let now_ms = record::unix_ms();
        if let Err(e) = recal::run_recalibration(agent, recal, &cfg.thresholds, now_ms) {
            warn!("yeniden kalibrasyon: {e:#}");
        }
    }
}

/// Kalıcı durumu yaz; kalibrasyon kipindeyse öneri dosyasını üret.
fn shutdown(cli: &Cli, cfg: &Config, agent: &mut Agent) -> Result<()> {
    if cfg.recalibration.enabled {
        if let Err(e) = recal::save_rolling(agent, &cfg.recalibration.state_dir) {
            warn!("kayan dağılım kaydedilemedi: {e:#}");
        }
    }
    agent.flush_samples();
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
    Ok(())
}
