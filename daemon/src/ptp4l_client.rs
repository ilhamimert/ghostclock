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
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use ghostclock_core::ptp4l::{
    build_get_request, parse_current_ds, parse_management_response, parse_parent_ds,
    parse_port_service_stats_np, parse_port_state, parse_port_stats_np, parse_time_status_np,
    PortState, Ptp4lSnapshot, MID_CURRENT_DATA_SET, MID_PARENT_DATA_SET, MID_PORT_DATA_SET,
    MID_PORT_SERVICE_STATS_NP, MID_PORT_STATS_NP, MID_TIME_STATUS_NP,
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
    ///
    /// Başka sequenceId taşıyan datagramlar atılır: çok portlu ptp4l "tüm
    /// portlar" hedefine port başına bir yanıt verir ve geç gelen yanıtlar
    /// sokette kalır. Bekleme toplamda `RECV_TIMEOUT` ile sınırlıdır.
    pub fn get(&mut self, mgmt_id: u16) -> Result<Vec<u8>> {
        self.seq = self.seq.wrapping_add(1);
        let req = build_get_request(self.domain, self.seq, mgmt_id);
        self.sock.send(&req).context("send")?;

        let deadline = Instant::now() + RECV_TIMEOUT;
        let mut buf = [0u8; 1500];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("ptp4l yanıtı {RECV_TIMEOUT:?} içinde gelmedi");
            }
            self.sock.set_read_timeout(Some(left))?;
            let n = self
                .sock
                .recv(&mut buf)
                .with_context(|| format!("recv (timeout {RECV_TIMEOUT:?}?)"))?;
            let reply = &buf[..n];
            let stale = reply
                .get(30..32)
                .is_some_and(|s| s != self.seq.to_be_bytes().as_slice());
            if !stale {
                return parse_management_response(reply, self.seq, mgmt_id);
            }
        }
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
            bail!("ptp4l hiçbir dataset'e yanıt vermedi");
        }
        // İstatistikler yalnız canlı bir ptp4l'e sorulur (aksi halde her soru
        // ayrıca zaman aşımı bekler); desteklenmiyorsa alan boş kalır.
        if let Ok(d) = self.get(MID_PORT_STATS_NP) {
            s.port_stats = parse_port_stats_np(&d).ok();
        }
        if let Ok(d) = self.get(MID_PORT_SERVICE_STATS_NP) {
            s.service_stats = parse_port_service_stats_np(&d).ok();
        }
        s.servo_locked = matches!(s.port_state, Some(PortState::Slave))
            && s.time_status.map(|t| t.gm_present).unwrap_or(false);
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;
    use std::time::Instant;

    /// Sahte ptp4l: her isteğe `replies(istek)` datagramlarıyla yanıt verir.
    /// Yanıt = isteğin kopyası, actionField RESPONSE (dataField sıfır).
    fn fake_ptp4l(replies: fn(Vec<u8>) -> Vec<Vec<u8>>) -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("gc-fake-{}-{n}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let server = UnixDatagram::bind(&path).unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while let Ok((len, from)) = server.recv_from(&mut buf) {
                let mut response = buf[..len].to_vec();
                response[34 + 12] = 2;
                for datagram in replies(response) {
                    let _ = server.send_to_addr(&datagram, &from);
                }
            }
        });
        path.to_string_lossy().into_owned()
    }

    fn stale(mut response: Vec<u8>) -> Vec<u8> {
        response[31] = response[31].wrapping_sub(1);
        response
    }

    #[test]
    fn poll_collects_port_statistics() {
        let path = fake_ptp4l(|r| vec![r]);
        let s = ManagementClient::connect(&path).unwrap().poll().unwrap();
        assert!(s.port_stats.is_some() && s.service_stats.is_some());
    }

    #[test]
    fn stale_sequence_replies_are_discarded() {
        let path = fake_ptp4l(|r| vec![stale(r.clone()), r]);
        let mut c = ManagementClient::connect(&path).unwrap();
        for _ in 0..3 {
            assert!(c.get(MID_TIME_STATUS_NP).is_ok());
        }
    }

    #[test]
    fn only_stale_replies_end_at_the_deadline() {
        let path = fake_ptp4l(|r| vec![stale(r.clone()), stale(r)]);
        let mut c = ManagementClient::connect(&path).unwrap();
        let start = Instant::now();
        assert!(c.get(MID_TIME_STATUS_NP).is_err());
        assert!(start.elapsed() >= RECV_TIMEOUT);
        assert!(start.elapsed() < RECV_TIMEOUT * 4);
    }
}
