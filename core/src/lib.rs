//! `ghostclock-core` — saf mantık kütüphanesi: OS/eBPF/Linux'a bağımlı DEĞİL.
//!
//! Buraya yalnız test edilebilir, platform-bağımsız kod girer: ABI struct'ları,
//! yapılandırma parse, istatistik detektörleri, durum makinesi, füzyon motoru,
//! ptp4l TLV parse. Soket/ioctl/eBPF-yükleme gibi OS-özel kod `daemon` crate'inde
//! kalır (bkz `../../daemon/src/`).
//!
//! Bu ayrımın nedeni: `daemon` crate'inin `build.rs`'i eBPF nesnesini clang ile
//! derler (yalnız Linux + libbpf araç zincirinde çalışır). `core`'un `build.rs`'i
//! yoktur — `cargo test -p ghostclock-core` her platformda, araç zinciri olmadan
//! saniyeler içinde çalışır.

pub mod abi;
pub mod baseline;
pub mod calibrate;
pub mod clock_guard;
pub mod config;
pub mod event;
pub mod fuse;
pub mod gm;
pub mod msg_health;
pub mod phc;
pub mod pipeline;
pub mod ptp4l;
pub mod rolling;
pub mod rtp;
pub mod sample_log;
pub mod state;
pub mod sync_correlate;
#[cfg(test)]
mod test_util;
