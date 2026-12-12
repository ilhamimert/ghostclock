//! `bpf/ptp_probe.h` ABI'sinin Rust aynası. Biri değişince diğeri değişmeli.
//! (İleride: `bindgen` ile otomatik üret.)
//!
//! Ringbuf'tan gelen ham baytlar bu struct'lara `read_unaligned` ile map'lenir;
//! layout eBPF tarafıyla birebir aynı olmalı (`#[repr(C)]`).

#![allow(dead_code)]

pub const GC_EV_PTP: u32 = 1;
pub const GC_EV_RTP_FLUSH: u32 = 2;

pub const GC_LEG_UNKNOWN: u8 = 0;
pub const GC_LEG_A: u8 = 1;
pub const GC_LEG_B: u8 = 2;

pub const GC_ESS_UNKNOWN: u8 = 0;
pub const GC_ESS_VIDEO: u8 = 1;
pub const GC_ESS_AUDIO: u8 = 2;
pub const GC_ESS_ANC: u8 = 3;

pub const GC_IAT_BUCKETS: usize = 64;

// PTP messageType
pub const GC_PTP_SYNC: u8 = 0x0;
pub const GC_PTP_FOLLOW_UP: u8 = 0x8;
pub const GC_PTP_DELAY_RESP: u8 = 0x9;
pub const GC_PTP_ANNOUNCE: u8 = 0xB;
pub const GC_PTP_SIGNALING: u8 = 0xC;

// Signaling TLV tipleri (unicast pazarlığı, IEEE 1588-2019 §16.1)
pub const SIG_TLV_REQUEST: u16 = 0x0004;
pub const SIG_TLV_GRANT: u16 = 0x0005;
pub const SIG_TLV_CANCEL: u16 = 0x0006;
pub const SIG_TLV_ACK_CANCEL: u16 = 0x0007;

/// flagField.unicastFlag
pub const PTP_FLAG_UNICAST: u16 = 0x0400;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct GcPtpEvent {
    pub t_tai_ns: u64,
    pub correction_field: u64,
    pub origin_ts_ns: u64,
    pub gm_identity: u64,
    pub src_clock_id: [u8; 8],
    pub src_port_number: u16,
    pub sequence_id: u16,
    pub flag_field: u16,
    pub msg_type: u8,
    pub ptp_version: u8,
    pub domain: u8,
    pub leg: u8,
    pub two_step: u8,
    pub transport: u8,
    pub gm_clock_class: u8,
    pub gm_clock_accuracy: u8,
    pub gm_offset_scaled_log_variance: u16,
    pub gm_priority1: u8,
    pub gm_priority2: u8,
    pub steps_removed: u16,
    pub time_source: u8,
    /// Signaling ilk TLV: talep edilen mesaj tipi.
    pub sig_msg_type: u8,
    /// Signaling ilk TLV tipi (`SIG_TLV_*`); 0 = yok.
    pub sig_tlv_type: u16,
    /// REQUEST/GRANT durationField (saniye); GRANT'ta 0 = ret.
    pub sig_duration_s: u32,
    /// logInterMessagePeriod ham bayt (`as i8` ile yorumlanır).
    pub sig_log_period: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct GcRtpEvent {
    pub t_tai_ns: u64,
    pub ssrc: u32,
    pub recv: u32,
    pub lost: u32,
    pub reorder: u32,
    pub dup: u32,
    pub iat_hist: [u32; GC_IAT_BUCKETS],
    pub last_rtp_ts: u32,
    pub last_seq: u16,
    pub leg: u8,
    pub essence: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union GcEventBody {
    pub ptp: GcPtpEvent,
    pub rtp: GcRtpEvent,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GcEvent {
    pub kind: u32,
    pub ifindex: u32,
    pub body: GcEventBody,
}

impl GcEvent {
    /// Ringbuf callback'inden gelen `&[u8]` -> `GcEvent`.
    /// Güvenlik: `bytes.len() >= size_of::<GcEvent>()` ve kaynak eBPF ringbuf olmalı.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < std::mem::size_of::<GcEvent>() {
            return None;
        }
        // SAFETY: layout eBPF tarafıyla repr(C) uyumlu; kopya alıyoruz.
        Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const GcEvent) })
    }
}

/// clockIdentity + portNumber — PTP kaynak saat kimliği.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PortIdentity {
    pub clock_id: [u8; 8],
    pub port: u16,
}

impl PortIdentity {
    pub fn from_ptp(ev: &GcPtpEvent) -> Self {
        Self {
            clock_id: ev.src_clock_id,
            port: ev.src_port_number,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `bpf/ptp_probe.h` içindeki `_Static_assert` boyutlarıyla aynı olmalı.
    #[test]
    fn layout_matches_bpf_header() {
        assert_eq!(std::mem::size_of::<GcPtpEvent>(), 72);
        assert_eq!(std::mem::size_of::<GcEvent>(), 304);
    }
}
