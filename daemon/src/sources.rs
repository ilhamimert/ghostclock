//! Arayüz başına userspace ölçüm kaynakları: Tier 0 (ptp4l), Tier 1 (soket
//! zaman damgası), Tier 2 (monitor-only ptp4l). Hepsi OPSİYONEL (mimari §0.4).

use std::time::{Duration, Instant};

use ghostclock_core::ptp4l::Ptp4lSnapshot;
use tracing::{info, warn};

use crate::hwts::HwTimestamper;
use crate::ptp4l_client::ManagementClient;

const RETRY_PERIOD: Duration = Duration::from_secs(10);

/// Kopunca yeniden bağlanan ptp4l kaynağı. Veri yoksa snapshot BOŞTUR —
/// eski değer asla tekrar kullanılmaz.
pub struct Ptp4lSource {
    label: &'static str,
    path: String,
    domain: u8,
    client: Option<ManagementClient>,
    last_attempt: Option<Instant>,
    pub snapshot: Option<Ptp4lSnapshot>,
}

impl Ptp4lSource {
    pub fn new(label: &'static str, path: &str, domain: u8) -> Self {
        Self {
            label,
            path: path.to_owned(),
            domain,
            client: None,
            last_attempt: None,
            snapshot: None,
        }
    }

    pub fn poll(&mut self) {
        if self.client.is_none() && !self.reconnect() {
            return;
        }
        let Some(client) = self.client.as_mut() else {
            return;
        };
        match client.poll() {
            Ok(s) => self.snapshot = Some(s),
            Err(e) => {
                warn!("{} ({}) koptu: {e:#}", self.label, self.path);
                self.client = None;
                self.snapshot = None;
            }
        }
    }

    fn reconnect(&mut self) -> bool {
        if self
            .last_attempt
            .is_some_and(|t| t.elapsed() < RETRY_PERIOD)
        {
            return false;
        }
        self.last_attempt = Some(Instant::now());
        match ManagementClient::connect(&self.path) {
            Ok(mut c) => {
                c.set_domain(self.domain);
                info!("{} ({}) bağlandı", self.label, self.path);
                self.client = Some(c);
                true
            }
            Err(e) => {
                warn!("{} ({}) bağlanamadı: {e:#}", self.label, self.path);
                false
            }
        }
    }
}

pub struct IfaceSources {
    pub ifindex: u32,
    pub tier0: Option<Ptp4lSource>,
    pub tier2: Option<Ptp4lSource>,
    pub hwts: Option<HwTimestamper>,
}

impl IfaceSources {
    pub fn poll_ptp4l(&mut self) {
        for source in [&mut self.tier0, &mut self.tier2].into_iter().flatten() {
            source.poll();
        }
    }

    pub fn drain_hwts(&mut self) {
        if let Some(h) = self.hwts.as_mut() {
            if let Err(e) = h.drain() {
                warn!("hwts drain: {e:#}");
            }
        }
    }

    pub fn tier0_snapshot(&self) -> Option<&Ptp4lSnapshot> {
        self.tier0.as_ref().and_then(|s| s.snapshot.as_ref())
    }

    pub fn mean_path_delay_ns(&self) -> f64 {
        self.tier0_snapshot()
            .and_then(|s| s.current)
            .map_or(0.0, |c| c.mean_path_delay_ns)
    }
}
