//! Test fixture'ları.

use crate::abi::{GcPtpEvent, GcRtpEvent, GC_IAT_BUCKETS, GC_LEG_A};

pub fn ptp_event(msg_type: u8, sequence_id: u16) -> GcPtpEvent {
    GcPtpEvent {
        t_tai_ns: 0,
        correction_field: 0,
        origin_ts_ns: 0,
        gm_identity: 0,
        src_clock_id: [1; 8],
        src_port_number: 1,
        sequence_id,
        flag_field: 0,
        msg_type,
        ptp_version: 2,
        domain: 127,
        leg: GC_LEG_A,
        two_step: 0,
        transport: 4,
        gm_clock_class: 6,
        gm_clock_accuracy: 0x21,
        gm_offset_scaled_log_variance: 0x4E5D,
        gm_priority1: 128,
        gm_priority2: 128,
        steps_removed: 1,
        time_source: 0x20,
        sig_msg_type: 0,
        sig_tlv_type: 0,
        sig_duration_s: 0,
        sig_log_period: 0,
        _pad: [0; 3],
    }
}

pub fn rtp_event(ssrc: u32, leg: u8, essence: u8) -> GcRtpEvent {
    GcRtpEvent {
        t_tai_ns: 0,
        ssrc,
        recv: 0,
        lost: 0,
        reorder: 0,
        dup: 0,
        iat_hist: [0; GC_IAT_BUCKETS],
        last_rtp_ts: 0,
        last_seq: 0,
        leg,
        essence,
    }
}
