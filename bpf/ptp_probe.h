/* SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
 *
 * GhostClock — kernel <-> userspace ABI
 *
 * Bu dosya eBPF programı ile Rust daemon arasındaki tek doğruluk kaynağıdır.
 * Rust tarafı `core/src/abi.rs` bunun birebir #[repr(C)] aynasıdır — biri
 * değişince diğeri de değişmeli (ileride bindgen ile otomatikleştirilecek).
 *
 * Mimari: docs/mimari.md §5.1 (eBPF paket probu), §10.2 (veri modeli)
 */
#ifndef GHOSTCLOCK_PTP_PROBE_H
#define GHOSTCLOCK_PTP_PROBE_H

#ifndef __bpf__
#include <stdint.h>
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

/* ---- sabitler ------------------------------------------------------------- */

#define GC_PTP_EVENT_PORT   319
#define GC_PTP_GENERAL_PORT 320
#define GC_ETH_P_1588       0x88F7   /* L2 PTP */
#define GC_ETH_P_IP         0x0800
#define GC_ETH_P_8021Q      0x8100

/* PTP messageType (IEEE 1588-2019 Tablo 36) */
#define GC_PTP_SYNC              0x0
#define GC_PTP_DELAY_REQ         0x1
#define GC_PTP_PDELAY_REQ        0x2
#define GC_PTP_PDELAY_RESP       0x3
#define GC_PTP_FOLLOW_UP         0x8
#define GC_PTP_DELAY_RESP        0x9
#define GC_PTP_PDELAY_RESP_FUP   0xA
#define GC_PTP_ANNOUNCE          0xB
#define GC_PTP_SIGNALING         0xC
#define GC_PTP_MANAGEMENT        0xD

/* olay tipleri (struct gc_event.kind) */
#define GC_EV_PTP        1   /* tek PTP mesajı gözlemi */
#define GC_EV_RTP_FLUSH  2   /* 1 Hz per-SSRC RTP özeti */

/* leg (SMPTE ST 2022-7 bacağı) */
#define GC_LEG_UNKNOWN 0
#define GC_LEG_A       1
#define GC_LEG_B       2

/* essence sınıfı */
#define GC_ESS_UNKNOWN 0
#define GC_ESS_VIDEO   1   /* ST 2110-20 */
#define GC_ESS_AUDIO   2   /* ST 2110-30 / AES67 */
#define GC_ESS_ANC     3   /* ST 2110-40 */

/* paketler-arası varış histogramı: log-lineer, oktav başına 4 kova, taban 256 ns
 * (256 ns .. 16 ms). Rust aynası: core/src/rtp.rs::bucket_upper_ns */
#define GC_IAT_BUCKETS 64

/* ---- PTP olayı ---------------------------------------------------------- */

struct gc_ptp_event {
	__u64 t_tai_ns;           /* bpf_ktime_get_tai_ns() — HW ts DEĞİL; korelasyon penceresi + fallback */
	__u64 correction_field;   /* ns * 2^16, işaretli fixed-point (host byte order'a çevrilmiş) */
	__u64 origin_ts_ns;       /* Sync/Follow_Up/Delay_Resp: (precise)originTimestamp, ns (sec*1e9 + nsec) */
	__u64 gm_identity;        /* Announce: grandmasterIdentity (8B, be64) */
	__u8  src_clock_id[8];    /* sourcePortIdentity.clockIdentity */
	__u16 src_port_number;    /* sourcePortIdentity.portNumber */
	__u16 sequence_id;
	__u16 flag_field;         /* header flagField (be16 -> host) */
	__u8  msg_type;           /* GC_PTP_* */
	__u8  ptp_version;        /* versionPTP (2 = 1588-2008, 2 + minor 1 = 2019) */
	__u8  domain;
	__u8  leg;                /* GC_LEG_* (ingress ifindex eşlemesinden) */
	__u8  two_step;           /* flagField.twoStepFlag */
	__u8  transport;          /* 4 = UDP/IPv4, 2 = L2 */
	/* Announce alanları (msg_type == GC_PTP_ANNOUNCE ise anlamlı) */
	__u8  gm_clock_class;
	__u8  gm_clock_accuracy;
	__u16 gm_offset_scaled_log_variance;
	__u8  gm_priority1;
	__u8  gm_priority2;
	__u16 steps_removed;
	__u8  time_source;
	__u8  sig_msg_type;    /* Signaling ilk TLV: talep edilen mesaj tipi (üst nibble) */
	__u16 sig_tlv_type;    /* 0x0004 REQUEST, 0x0005 GRANT, 0x0006 CANCEL, 0x0007 ACK_CANCEL; 0 = yok */
	__u32 sig_duration_s;  /* REQUEST/GRANT durationField; GRANT'ta 0 = ret */
	__u8  sig_log_period;  /* logInterMessagePeriod ham bayt (Rust'ta as i8) */
	__u8  _pad[3];
};

/* ---- RTP per-SSRC özeti (1 Hz flush) ---------------------------------- */

struct gc_rtp_event {
	__u64 t_tai_ns;
	__u32 ssrc;
	__u32 recv;               /* pencerede alınan paket */
	__u32 lost;               /* seq boşluğundan türetilen */
	__u32 reorder;
	__u32 dup;
	__u32 iat_hist[GC_IAT_BUCKETS];  /* paketler-arası varış, log2(ns) kovaları */
	__u32 last_rtp_ts;        /* son RTP timestamp alanı */
	__u16 last_seq;
	__u8  leg;                /* GC_LEG_* */
	__u8  essence;            /* GC_ESS_* */
};

/* ---- ringbuf zarfı ---------------------------------------------------- */

struct gc_event {
	__u32 kind;               /* GC_EV_PTP | GC_EV_RTP_FLUSH */
	__u32 ifindex;
	union {
		struct gc_ptp_event ptp;
		struct gc_rtp_event rtp;
	} u;
};

/* boyutlar core/src/abi.rs testleriyle aynı olmalı */
_Static_assert(sizeof(struct gc_ptp_event) == 72, "gc_ptp_event boyutu 72 olmali");
_Static_assert(sizeof(struct gc_event) == 304, "gc_event boyutu 304 olmali");

/* ---- config (BPF_MAP_TYPE_HASH: cfg) -------------------------------------
 * key: __u32 mcast_be (be32 IPv4 grup)   value: struct gc_group_cfg
 * PTP domain'leri ve leg->ifindex eşlemesi ayrı array map'lerde (bkz .bpf.c)
 */
struct gc_group_cfg {
	__u8 essence;   /* GC_ESS_* */
	__u8 leg;       /* GC_LEG_* */
	__u8 _pad[2];
};

/* program sayaçları (BPF_MAP_TYPE_PERCPU_ARRAY: stats) */
enum gc_stat {
	GC_STAT_SEEN = 0,
	GC_STAT_PTP,
	GC_STAT_RTP,
	GC_STAT_RB_FULL,     /* ringbuf reserve başarısız */
	GC_STAT_PARSE_DROP,  /* sınır kontrolü / kısa paket */
	GC_STAT__MAX,
};

#endif /* GHOSTCLOCK_PTP_PROBE_H */
