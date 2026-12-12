//! eBPF yükleme + TC clsact ingress attach + ringbuf tüketici.
//!
//! Varsayılan yol (mimari §2.3): TC clsact — NIC reset yok. XDP opt-in ayrı
//! (henüz yok).
//!
//! Skeleton (`libbpf-cargo::SkeletonBuilder`, bkz `build.rs`) tek `'obj` ömrüne
//! bağlı bir API üretiyor (`PtpProbeSkelBuilder::open(&mut MaybeUninit<..>)`).
//! Bu ajan tek skeleton'u süreç ömrü boyunca tutacağı için depoyu ve yüklenmiş
//! skeleton'ı `Box::leak` ile `'static` yapıyoruz — kasıtlı, tek seferlik,
//! sürecin sonuna kadar yaşayan bir kaynak (yaygın libbpf-rs deseni).

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};
use std::rc::Rc;
use std::time::Duration;

use anyhow::{Context, Result};
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{
    MapCore, MapFlags, RingBuffer, RingBufferBuilder, TcHook, TcHookBuilder, TC_INGRESS,
};

use ghostclock_core::abi::{GcEvent, GcEventBody, GcRtpEvent, GC_EV_RTP_FLUSH, GC_IAT_BUCKETS};
use ghostclock_core::config::Config;

mod ptp_probe {
    include!(concat!(env!("OUT_DIR"), "/ptp_probe.skel.rs"));
}
use ptp_probe::{PtpProbeSkel, PtpProbeSkelBuilder};

pub struct Probe {
    // `Box::leak`'lenmiş — süreç ömrü boyunca yaşar (bkz. modül dokümanı).
    skel: &'static mut PtpProbeSkel<'static>,
    ring: RingBuffer<'static>,
    queue: Rc<RefCell<VecDeque<GcEvent>>>,
    tc_hooks: Vec<TcHook>,
    ifaces: Vec<(String, u32)>,
}

impl Probe {
    /// eBPF nesnesini yükler, config map'lerini yazar, her arayüze clsact
    /// ingress filtresi bağlar, ringbuf tüketicisini kurar.
    pub fn load_and_attach(cfg: &Config) -> Result<Self> {
        let storage: &'static mut MaybeUninit<libbpf_rs::OpenObject> =
            Box::leak(Box::new(MaybeUninit::uninit()));

        let builder = PtpProbeSkelBuilder::default();
        let open_skel = builder.open(storage).context("eBPF nesnesi açılamadı")?;
        let skel = open_skel
            .load()
            .context("eBPF nesnesi yüklenemedi (verifier?)")?;
        let skel: &'static mut PtpProbeSkel<'static> = Box::leak(Box::new(skel));

        populate_maps(skel, cfg)?;

        let queue = Rc::new(RefCell::new(VecDeque::<GcEvent>::new()));
        let queue_cb = Rc::clone(&queue);
        let mut rb_builder = RingBufferBuilder::new();
        rb_builder
            .add(&skel.maps.events, move |data: &[u8]| {
                if let Some(ev) = GcEvent::from_bytes(data) {
                    queue_cb.borrow_mut().push_back(ev);
                }
                0
            })
            .context("ringbuf callback eklenemedi")?;
        let ring = rb_builder.build().context("ringbuf inşa edilemedi")?;

        let mut tc_hooks = Vec::new();
        let mut ifaces = Vec::new();
        for iface in &cfg.interfaces {
            let ifindex = nix::net::if_::if_nametoindex(iface.name.as_str())
                .with_context(|| format!("arayüz bulunamadı: {}", iface.name))?;

            let prog_fd = skel.progs.gc_ingress.as_fd();
            let mut hook_builder = TcHookBuilder::new(prog_fd);
            hook_builder
                .ifindex(ifindex as i32)
                .replace(true)
                .handle(1)
                .priority(1);
            let mut hook = hook_builder.hook(TC_INGRESS);
            hook.create()
                .with_context(|| format!("clsact qdisc oluşturulamadı: {}", iface.name))?;
            hook.attach()
                .with_context(|| format!("tc filter attach başarısız: {}", iface.name))?;

            tc_hooks.push(hook);
            ifaces.push((iface.name.clone(), ifindex));
        }

        Ok(Self {
            skel,
            ring,
            queue,
            tc_hooks,
            ifaces,
        })
    }

    /// Ringbuf'u `timeout_ms` boyunca poll et; hazır olayları `on_event`'e sırayla ver.
    ///
    /// `EINTR` (ör. bir sinyal — SIGTERM'in ana döngüyü uyandırması sırasında)
    /// gerçek bir hata değildir; sessizce yut ve devam et (main.rs her tur zaten
    /// tekrar çağırıyor).
    pub fn poll<F: FnMut(GcEvent)>(&mut self, timeout_ms: u64, mut on_event: F) -> Result<()> {
        match self.ring.poll(Duration::from_millis(timeout_ms)) {
            Ok(()) => {}
            Err(e) if e.kind() == libbpf_rs::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("ringbuf poll"),
        }
        let mut q = self.queue.borrow_mut();
        while let Some(ev) = q.pop_front() {
            on_event(ev);
        }
        Ok(())
    }

    /// per-SSRC RTP state map'ini oku, CPU değerlerini topla, akış başına bir
    /// `GC_EV_RTP_FLUSH` üret. Sayaçlar KÜMÜLATİFTİR ve silinmez (silmek pencere
    /// sınırındaki paketleri kaybettirir); farkı `core::rtp::RtpTracker` alır.
    ///
    /// Anahtar (eBPF ile birebir): `u64 = (ssrc << 8) | leg`, native byte order.
    pub fn drain_rtp<F: FnMut(GcEvent)>(&mut self, mut on_event: F) -> Result<()> {
        let map = &self.skel.maps.rtp_ssrc_state;
        let keys: Vec<Vec<u8>> = map.keys().collect();

        for key in keys {
            let Ok(key_arr) = <[u8; 8]>::try_from(key.as_slice()) else {
                continue;
            };
            let percpu = match map.lookup_percpu(&key, MapFlags::ANY) {
                Ok(Some(v)) => v,
                _ => continue,
            };

            let mut agg = RawRtpState::default();
            let mut seen = false;
            let mut best_arrival: u64 = 0;
            for raw in &percpu {
                if raw.len() < std::mem::size_of::<RawRtpState>() {
                    continue;
                }
                // SAFETY: uzunluk kontrol edildi; `RawRtpState` repr(C), eBPF
                // tarafındaki `struct gc_rtp_state` ile bayt-bayt aynı.
                let s = unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const RawRtpState) };
                if s.have == 0 {
                    continue; // bu CPU'da bu SSRC hiç görülmemiş
                }
                seen = true;
                agg.essence = s.essence;
                agg.recv = agg.recv.wrapping_add(s.recv);
                agg.lost = agg.lost.wrapping_add(s.lost);
                agg.reorder = agg.reorder.wrapping_add(s.reorder);
                agg.dup = agg.dup.wrapping_add(s.dup);
                for i in 0..GC_IAT_BUCKETS {
                    agg.iat_hist[i] = agg.iat_hist[i].wrapping_add(s.iat_hist[i]);
                }
                if s.last_arrival_ns >= best_arrival {
                    best_arrival = s.last_arrival_ns;
                    agg.last_rtp_ts = s.last_rtp_ts;
                    agg.last_seq = s.last_seq;
                }
            }
            if !seen {
                continue;
            }

            let key_u64 = u64::from_ne_bytes(key_arr);
            let ssrc = (key_u64 >> 8) as u32;
            let leg = (key_u64 & 0xFF) as u8;

            let ev = GcEvent {
                kind: GC_EV_RTP_FLUSH,
                ifindex: 0, // RTP kaydı arayüze değil bacağa (leg) bağlıdır
                body: GcEventBody {
                    rtp: GcRtpEvent {
                        t_tai_ns: best_arrival,
                        ssrc,
                        recv: agg.recv,
                        lost: agg.lost,
                        reorder: agg.reorder,
                        dup: agg.dup,
                        iat_hist: agg.iat_hist,
                        last_rtp_ts: agg.last_rtp_ts,
                        last_seq: agg.last_seq,
                        leg,
                        essence: agg.essence,
                    },
                },
            };
            on_event(ev);
        }
        Ok(())
    }

    /// Yüklenen programın çekirdek kimliği ve etiketi (16 onaltılık karakter).
    /// Alınamazsa uyarılır; ajan çalışmaya devam eder.
    pub fn prog_info(&self) -> Option<(u32, String)> {
        let fd = self.skel.progs.gc_ingress.as_fd().as_raw_fd();
        // SAFETY: `bpf_prog_info` düz bir C yapısıdır; sıfır geçerli bir değerdir.
        let mut info: libbpf_rs::libbpf_sys::bpf_prog_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&info) as u32;
        // SAFETY: `fd` skeleton yaşadıkça açık; `info`/`len` geçerli ve `len`
        // yapının gerçek boyutu.
        let rc = unsafe { libbpf_rs::libbpf_sys::bpf_prog_get_info_by_fd(fd, &mut info, &mut len) };
        if rc != 0 {
            tracing::warn!("eBPF program bilgisi alınamadı (rc={rc})");
            return None;
        }
        let tag = info.tag.iter().map(|b| format!("{b:02x}")).collect();
        Some((info.id, tag))
    }

    pub fn detach(mut self) {
        for hook in &mut self.tc_hooks {
            let _ = hook.detach();
        }
    }
}

/// `bpf/ptp_probe.h`'teki `struct gc_rtp_state`'in bayt-bayt Rust aynası
/// (repr(C), 288 bayt). Yalnız `drain_rtp`'nin ham per-CPU değerleri okuması
/// için — `abi.rs`'e taşınmadı çünkü ringbuf ABI'sinin parçası değil, yalnız
/// bir map value type'ı.
#[repr(C)]
#[derive(Clone, Copy)]
struct RawRtpState {
    last_arrival_ns: u64,
    recv: u32,
    lost: u32,
    reorder: u32,
    dup: u32,
    iat_hist: [u32; GC_IAT_BUCKETS],
    last_rtp_ts: u32,
    last_seq: u16,
    have: u8,
    essence: u8,
}

impl Default for RawRtpState {
    fn default() -> Self {
        // SAFETY: tüm alanlar tamsayı/tamsayı dizisi; sıfır geçerli bir değerdir.
        unsafe { std::mem::zeroed() }
    }
}

/// `cfg_domains` / `cfg_leg` / `cfg_groups` map'lerini config'ten doldur.
fn populate_maps(skel: &mut PtpProbeSkel<'_>, cfg: &Config) -> Result<()> {
    let one: [u8; 1] = [1];
    for &domain in &cfg.ptp_domains {
        let key = (domain as u32).to_ne_bytes();
        skel.maps
            .cfg_domains
            .update(&key, &one, MapFlags::ANY)
            .context("cfg_domains yazılamadı")?;
    }

    for iface in &cfg.interfaces {
        let ifindex = nix::net::if_::if_nametoindex(iface.name.as_str())
            .with_context(|| format!("arayüz bulunamadı: {}", iface.name))?;
        let key = ifindex.to_ne_bytes();
        let val = [iface.leg.as_abi()];
        skel.maps
            .cfg_leg
            .update(&key, &val, MapFlags::ANY)
            .context("cfg_leg yazılamadı")?;
    }

    let groups: BTreeMap<u32, (u8, u8)> = cfg.group_map();
    for (group_be, (essence, leg)) in groups {
        let key = group_be.to_ne_bytes();
        // struct gc_group_cfg { u8 essence; u8 leg; u8 _pad[2]; } — repr(C) sırasıyla
        let val = [essence, leg, 0u8, 0u8];
        skel.maps
            .cfg_groups
            .update(&key, &val, MapFlags::ANY)
            .context("cfg_groups yazılamadı")?;
    }

    Ok(())
}
