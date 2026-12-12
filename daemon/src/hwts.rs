//! Donanım (gerçek PHC'li NIC'te) veya yazılım (WSL2/sanal NIC'te — tek test
//! edilebilir yol) RX zaman damgası toplayıcı (Tier 1, mimari §2.2-2.3, §3).
//!
//! Neden ayrı bir soket: TC BPF `skb->hwtstamps`'e erişemez. Burada PTP event
//! portuna (319) kendi UDP soketimizi açıp multicast grubuna (224.0.1.129)
//! bağlanıyor ve katılıyoruz, `SO_TIMESTAMPING` ile RX zaman damgasını (`SCM_TIMESTAMPING`
//! ancillary/control mesajı) `recvmsg()`'den okuyoruz. Bu, eBPF'in gördüğü
//! AYNI Sync paketinin bizim kendi NIC/kernelimizdeki gerçek varış anıdır (t2).
//!
//! Donanım NIC yoksa (ör. WSL2 sanal arayüz) `SOF_TIMESTAMPING_RX_HARDWARE`
//! sessizce boş kalır, `SOF_TIMESTAMPING_SOFTWARE` devreye girer — kod AYNI,
//! yalnız hangi zaman kaynağının dolu geldiği farklı (bkz `TimestampSource`).
//!
//! GÜVENLİK: soket `INADDR_ANY`'ye DEĞİL grup adresine bağlanır. Linux unicast
//! bir datagramı aynı porttaki soketlerden yalnız BİRİNE verir; joker adresli
//! bir dinleyici üretim ptp4l'in unicast Sync/Delay_Req paketlerini çalabilir
//! (gözlemlendi). Bunun bedeli bilinçlidir: unicast Sync alınmaz, yani unicast
//! kipinde Tier 1 ölçümü yoktur.
//!
//! Rust std bu düzeyde soket kontrolü (raw `SO_TIMESTAMPING` + cmsg parse)
//! sunmuyor; bilerek `libc` ile ham syscall kullanılıyor (yaygın pattern —
//! gerçek dünya PTP/zaman damgası kütüphaneleri hep böyle yapar).

#![allow(dead_code)]

use std::collections::HashMap;
use std::ffi::CString;
use std::mem::size_of;
use std::os::unix::io::RawFd;

use anyhow::{bail, Result};
use ghostclock_core::abi::PortIdentity;
use libc::c_void;
use tracing::warn;

const PTP_EVENT_PORT: u16 = 319;
const PTP_MCAST_GROUP: [u8; 4] = [224, 0, 1, 129]; // ST 2059-2 varsayılan PTP multicast

// linux/net_tstamp.h + linux/socket.h — kernel ABI sabitleri, `libc` crate'inin
// her sürümde export ettiği garanti olmadığı için burada elle tanımlı
// (değerler kernel UAPI'sinde stabildir, değişmez).
const SOF_TIMESTAMPING_RX_HARDWARE: u32 = 1 << 2;
const SOF_TIMESTAMPING_RX_SOFTWARE: u32 = 1 << 3;
const SOF_TIMESTAMPING_SOFTWARE: u32 = 1 << 4;
const SOF_TIMESTAMPING_RAW_HARDWARE: u32 = 1 << 6;
const SO_TIMESTAMPING: libc::c_int = 37; // linux/asm-generic/socket.h
                                         // cmsg tipi SO_TIMESTAMPING ile AYNIDIR (29 = SO_TIMESTAMP, farklı bir şey).
const SCM_TIMESTAMPING: libc::c_int = SO_TIMESTAMPING;

/// `SCM_TIMESTAMPING` ancillary verisi: `struct scm_timestamping { struct timespec ts[3]; }`.
/// ts[0]=software, ts[1]=kullanılmıyor (deprecated), ts[2]=raw hardware.
#[repr(C)]
#[derive(Clone, Copy)]
struct ScmTimestamping {
    ts: [libc::timespec; 3],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampSource {
    Hardware,
    Software,
    /// Ne HW ne SW damgası geldi (NIC/kernel desteklemiyor) — `t2` güvenilmez.
    None,
}

/// Bir PTP event mesajının (yalnız Sync — Delay_Req/Resp de buradan geçer
/// ama şu an kullanılmıyor) RX damgası.
#[derive(Debug, Clone, Copy)]
pub struct HwStamp {
    pub port: PortIdentity,
    pub sequence_id: u16,
    pub msg_type: u8,
    pub t2_ns: i64,
    pub source: TimestampSource,
}

pub struct HwTimestamper {
    fd: RawFd,
    iface: String,
    /// (port, seqId, msgType) -> (t2, kaynak) — eBPF olayı (Sync/Follow_Up)
    /// geldiğinde eşleşen damga `take()` ile çekilir.
    pending: HashMap<(PortIdentity, u16, u8), (i64, TimestampSource)>,
}

impl HwTimestamper {
    /// Belirtilen arayüzde PTP event-port (319) UDP soketini açar, multicast
    /// grubuna katılır, `SO_TIMESTAMPING` ister. Başarısız olursa hata döner
    /// — çağıran (main.rs) bunu FATAL yapmamalı (mimari §0.4): Tier 1 olmadan
    /// da eBPF+Tier0 çalışmaya devam etmeli.
    pub fn open(iface: &str) -> Result<Self> {
        // SAFETY: her adım dönüş değeri kontrol ediliyor; hata halinde fd
        // kapatılıp erken çıkılıyor (fd sızıntısı yok).
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            if fd < 0 {
                bail!(
                    "socket(AF_INET, SOCK_DGRAM): {}",
                    std::io::Error::last_os_error()
                );
            }

            let reuse: libc::c_int = 1;
            if setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, reuse) != 0 {
                let e = close_with_err(fd, "SO_REUSEADDR");
                return Err(e);
            }

            // Yalnız belirtilen arayüzden dinle (çoklu-iface/leg ortamında
            // grup zaten aynı olsa da hangi NIC'ten geldiğini ayırt eder).
            let ifname = CString::new(iface)?;
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                ifname.as_ptr() as *const c_void,
                iface.len() as u32,
            ) != 0
            {
                let e = std::io::Error::last_os_error();
                libc::close(fd);
                bail!("SO_BINDTODEVICE({iface}): {e} (CAP_NET_RAW gerekebilir)");
            }

            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = PTP_EVENT_PORT.to_be();
            addr.sin_addr.s_addr = u32::from_be_bytes(PTP_MCAST_GROUP).to_be();
            if libc::bind(
                fd,
                &addr as *const _ as *const libc::sockaddr,
                size_of::<libc::sockaddr_in>() as u32,
            ) != 0
            {
                let e = std::io::Error::last_os_error();
                libc::close(fd);
                bail!("bind(224.0.1.129:{PTP_EVENT_PORT}): {e}");
            }

            let ifindex = match nix::net::if_::if_nametoindex(iface) {
                Ok(i) => i,
                Err(e) => {
                    libc::close(fd);
                    bail!("if_nametoindex({iface}): {e}");
                }
            };
            let mreqn = libc::ip_mreqn {
                imr_multiaddr: libc::in_addr {
                    s_addr: u32::from_be_bytes(PTP_MCAST_GROUP).to_be(),
                },
                imr_address: libc::in_addr { s_addr: 0 },
                imr_ifindex: ifindex as i32,
            };
            if libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_ADD_MEMBERSHIP,
                &mreqn as *const _ as *const c_void,
                size_of::<libc::ip_mreqn>() as u32,
            ) != 0
            {
                let e = std::io::Error::last_os_error();
                libc::close(fd);
                bail!("IP_ADD_MEMBERSHIP(224.0.1.129 @ {iface}): {e}");
            }

            // HW + SW bayraklarının hepsini iste; NIC hangisini destekliyorsa
            // o dolu gelir (mimari §2.2 — GhostClock ikisini de kabul eder).
            let ts_flags: u32 = SOF_TIMESTAMPING_RX_HARDWARE
                | SOF_TIMESTAMPING_RX_SOFTWARE
                | SOF_TIMESTAMPING_SOFTWARE
                | SOF_TIMESTAMPING_RAW_HARDWARE;
            if setsockopt_val(fd, libc::SOL_SOCKET, SO_TIMESTAMPING, ts_flags) != 0 {
                warn!(
                    "SO_TIMESTAMPING ayarlanamadı ({iface}): {} — zaman damgasız devam (t2 güvenilmez)",
                    std::io::Error::last_os_error()
                );
            }

            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);

            Ok(Self {
                fd,
                iface: iface.to_string(),
                pending: HashMap::new(),
            })
        }
    }

    /// Hazır tüm PTP event-port paketlerini (bloklamadan) oku, damgalarını
    /// `pending`'e ekle. `EAGAIN`'de sessizce durur (gerçek hata değil).
    pub fn drain(&mut self) -> Result<Vec<HwStamp>> {
        let mut out = Vec::new();
        loop {
            match self.recv_one() {
                Ok(Some(s)) => out.push(s),
                Ok(None) => break,
                Err(e) => {
                    warn!("hwts recv ({}): {e:#}", self.iface);
                    break;
                }
            }
        }
        if self.pending.len() > 4096 {
            self.pending.clear(); // eşleşmeyenler birikirse taşmayı önle
        }
        for s in out.iter().filter(|s| s.source != TimestampSource::None) {
            self.pending
                .insert((s.port, s.sequence_id, s.msg_type), (s.t2_ns, s.source));
        }
        Ok(out)
    }

    fn recv_one(&self) -> Result<Option<HwStamp>> {
        let mut buf = [0u8; 512];
        let mut cmsg_buf = [0u8; 256];

        // SAFETY: `msg`/`iov` yalnızca bu recvmsg çağrısı boyunca yaşıyor;
        // buffer'lar bu fonksiyonun stack'inde, geçerli boyutlarıyla veriliyor.
        let n = unsafe {
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut c_void,
                iov_len: buf.len(),
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut c_void;
            msg.msg_controllen = cmsg_buf.len();

            let n = libc::recvmsg(self.fd, &mut msg, 0);
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    return Ok(None);
                }
                return Err(e.into());
            }

            let (t2_ns, source) = Self::extract_timestamp(&msg);
            (n, t2_ns, source)
        };
        let (n, t2_ns, source) = (n.0 as usize, n.1, n.2);

        // PTP ortak başlığı (34 bayt) — bkz ptp_probe.bpf.c / IEEE1588 §13.3
        if n < 34 {
            return Ok(None);
        }
        let msg_type = buf[0] & 0x0F;
        let mut clock_id = [0u8; 8];
        clock_id.copy_from_slice(&buf[20..28]);
        let port = u16::from_be_bytes([buf[28], buf[29]]);
        let sequence_id = u16::from_be_bytes([buf[30], buf[31]]);

        Ok(Some(HwStamp {
            port: PortIdentity { clock_id, port },
            sequence_id,
            msg_type,
            t2_ns,
            source,
        }))
    }

    /// `msghdr.msg_control`'deki cmsg zincirinde `SCM_TIMESTAMPING`'i bul.
    /// SAFETY: `msg` geçerli, doldurulmuş bir `recvmsg` sonucu olmalı.
    unsafe fn extract_timestamp(msg: &libc::msghdr) -> (i64, TimestampSource) {
        let mut cmsg_ptr = libc::CMSG_FIRSTHDR(msg);
        while !cmsg_ptr.is_null() {
            let cmsg = &*cmsg_ptr;
            if cmsg.cmsg_level == libc::SOL_SOCKET && cmsg.cmsg_type == SCM_TIMESTAMPING {
                let data = libc::CMSG_DATA(cmsg_ptr) as *const ScmTimestamping;
                let scm = std::ptr::read_unaligned(data);
                let hw = scm.ts[2];
                let sw = scm.ts[0];
                if hw.tv_sec != 0 || hw.tv_nsec != 0 {
                    return (
                        hw.tv_sec as i64 * 1_000_000_000 + hw.tv_nsec as i64,
                        TimestampSource::Hardware,
                    );
                }
                if sw.tv_sec != 0 || sw.tv_nsec != 0 {
                    return (
                        sw.tv_sec as i64 * 1_000_000_000 + sw.tv_nsec as i64,
                        TimestampSource::Software,
                    );
                }
            }
            cmsg_ptr = libc::CMSG_NXTHDR(msg as *const _ as *mut _, cmsg_ptr);
        }
        (0, TimestampSource::None)
    }

    /// eBPF olayı geldiğinde eşleşen HW/SW damgayı iste.
    pub fn take(
        &mut self,
        port: PortIdentity,
        seq: u16,
        msg_type: u8,
    ) -> Option<(i64, TimestampSource)> {
        self.pending.remove(&(port, seq, msg_type))
    }
}

impl Drop for HwTimestamper {
    fn drop(&mut self) {
        // SAFETY: `fd` bu struct tarafından `open()`'da açıldı, başka kimse
        // sahiplenmiyor; Drop'ta bir kez kapatılır.
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// `setsockopt` için tek-değerli (u32/i32 vb.) kısayol.
/// SAFETY: `T` C ABI'sinde `size_of::<T>()` uzunluğunda düz bir değer olmalı.
unsafe fn setsockopt_val<T: Copy>(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    val: T,
) -> libc::c_int {
    libc::setsockopt(
        fd,
        level,
        name,
        &val as *const _ as *const c_void,
        size_of::<T>() as u32,
    )
}

fn close_with_err(fd: RawFd, what: &str) -> anyhow::Error {
    let e = std::io::Error::last_os_error();
    unsafe { libc::close(fd) };
    anyhow::anyhow!("{what}: {e}")
}

/// Tier 1 bağımsız offset: (t2 − t1) − mpd.
/// `t1_ns` = `SyncCorrelator`'ın çözdüğü gerçek Sync/Follow_Up zaman damgası;
/// `mean_path_delay_ns` = Tier 0'dan ödünç `meanPathDelay` (mimari §3 Tier 1).
pub fn tier1_offset_ns(t2_ns: i64, t1_ns: i64, mean_path_delay_ns: f64) -> i64 {
    ((t2_ns - t1_ns) as f64 - mean_path_delay_ns).round() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier1_offset_subtracts_path_delay() {
        // t2=1000, t1=900, mpd=50 -> (1000-900)-50 = 50
        assert_eq!(tier1_offset_ns(1000, 900, 50.0), 50);
    }
}
