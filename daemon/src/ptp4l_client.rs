//! linuxptp UDS transport (AF_UNIX SOCK_DGRAM) — mesaj kurma/parse
//! `ghostclock-core::ptp4l`'de (platform-bağımsız, testli); burada yalnız
//! soket I/O (Linux'a özgü).
//!
//! Kendi adresimizi **abstract namespace**'e bind ediyoruz (`\0ghostclock/pmc/<pid>`)
//! — dosya sistemi kirletmez, temizlik/stale-socket sorunu olmaz. `ptp4l`'in
//! kendisi filesystem path'te dinliyor (`/var/run/ptp4lro` vb.); datagram
//! soketler için bu bir sorun değil, iki uç farklı adres türünde olabilir.

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use ghostclock_core::ptp4l::{
    build_get_request, parse_current_ds, parse_management_response, parse_parent_ds,
    parse_port_state, parse_time_status_np, PortState, Ptp4lSnapshot, MID_CURRENT_DATA_SET,
    MID_PARENT_DATA_SET, MID_PORT_DATA_SET, MID_TIME_STATUS_NP,
};

const RECV_TIMEOUT: Duration = Duration::from_millis(500);

pub struct ManagementClient {
    sock: UnixDatagram,
    seq: u16,
    domain: u8,
}

impl ManagementClient {
    /// `server_path`: `ptp4l`'in UDS'i (Tier 0: `/var/run/ptp4lro`,
    /// Tier 2 monitor-only: `ptp4l-monitor.conf`'taki `uds_ro_address`).
    pub fn connect(server_path: &str) -> Result<Self> {
        // Aynı süreçte birden çok istemci (Tier 0 + Tier 2, A/B) olabilir.
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let bind_name = format!(
            "ghostclock/pmc/{}/{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let bind_addr = SocketAddr::from_abstract_name(bind_name.as_bytes())
            .context("abstract namespace adresi kurulamadı")?;
        let sock = UnixDatagram::bind_addr(&bind_addr)
            .with_context(|| format!("socket()+bind(@{bind_name})"))?;
        sock.connect(server_path)
            .with_context(|| format!("connect({server_path}) — ptp4l çalışıyor mu?"))?;
        sock.set_read_timeout(Some(RECV_TIMEOUT))?;
        Ok(Self {
            sock,
            seq: 0,
            domain: 0,
        })
    }

    pub fn set_domain(&mut self, domain: u8) {
        self.domain = domain;
    }

    /// Tek MANAGEMENT GET turu; doğrulanmış dataField'i döndürür.
    pub fn get(&mut self, mgmt_id: u16) -> Result<Vec<u8>> {
        self.seq = self.seq.wrapping_add(1);
        let req = build_get_request(self.domain, self.seq, mgmt_id);
        self.sock.send(&req).context("send")?;

        let mut buf = [0u8; 1500];
        let n = self
            .sock
            .recv(&mut buf)
            .with_context(|| format!("recv (timeout {RECV_TIMEOUT:?}?)"))?;
        parse_management_response(&buf[..n], self.seq, mgmt_id)
    }

    /// Bir poll turu: ilgili tüm datasetleri çek. Tek bir alan başarısız olursa
    /// (ör. port henüz o dataseti desteklemiyor) diğerleri yine de denenir.
    pub fn poll(&mut self) -> Result<Ptp4lSnapshot> {
        let mut s = Ptp4lSnapshot::default();
        if let Ok(d) = self.get(MID_TIME_STATUS_NP) {
            s.time_status = parse_time_status_np(&d).ok();
        }
        if let Ok(d) = self.get(MID_CURRENT_DATA_SET) {
            s.current = parse_current_ds(&d).ok();
        }
        if let Ok(d) = self.get(MID_PARENT_DATA_SET) {
            s.parent = parse_parent_ds(&d).ok();
        }
        if let Ok(d) = self.get(MID_PORT_DATA_SET) {
            s.port_state = parse_port_state(&d).ok();
        }
        if s.time_status.is_none()
            && s.current.is_none()
            && s.parent.is_none()
            && s.port_state.is_none()
        {
            anyhow::bail!("ptp4l hiçbir dataset'e yanıt vermedi");
        }
        s.servo_locked = matches!(s.port_state, Some(PortState::Slave))
            && s.time_status.map(|t| t.gm_present).unwrap_or(false);
        Ok(s)
    }
}
