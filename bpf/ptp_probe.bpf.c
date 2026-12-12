// SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
//
// GhostClock — pasif PTP + RTP paket patolojisi probu (TC clsact ingress)
//
// Ne yapar (mimari §5.1):
//   - PTP (UDP 319/320 veya L2 0x88F7) ortak başlığı + Announce + Sync/Follow_Up parse
//   - RTP media multicast: per-SSRC seq boşluğu / IAT histogramı / reorder / dup
//   - özet -> ringbuf; ayrıntı userspace'te
// Ne YAPMAZ:
//   - HW timestamp ÜRETMEZ (TC BPF erişemez). t_tai_ns yalnız korelasyon penceresi.
//     Gerçek t2, userspace SO_TIMESTAMPING'den (seqId/SSRC ile eşlenir) gelir.
//   - offset / meanPathDelay HESAPLAMAZ. BMCA yorumlamaz.
//
// Dönüş: TC_ACT_OK — paket dokunulmadan devam eder (pasif).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "ptp_probe.h"

#ifndef TC_ACT_OK
#define TC_ACT_OK 0
#endif

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* ---- maps ------------------------------------------------------------- */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);   /* 1 MiB */
} events SEC(".maps");

struct gc_ptp_src {
	__u16 last_seq[16];   /* msg_type -> son sequenceId */
	__u8  seen[16];
};
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);          /* clockIdentity[0..7] be64 */
	__type(value, struct gc_ptp_src);
} ptp_src_state SEC(".maps");

struct gc_rtp_state {
	__u64 last_arrival_ns;
	__u32 recv, lost, reorder, dup;
	__u32 iat_hist[GC_IAT_BUCKETS];
	__u32 last_rtp_ts;
	__u16 last_seq;
	__u8  have;
	__u8  essence;
};

/* yeni akış kaydı şablonu — 288 baytı BPF stack'ine koymamak için .bss'te */
static struct gc_rtp_state rtp_zero;
struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);	/* eski akışlar kendiliğinden düşer */
	__uint(max_entries, 4096);
	__type(key, __u64);          /* (ssrc << 8) | leg */
	__type(value, struct gc_rtp_state);
} rtp_ssrc_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);          /* dst mcast IPv4, be32 */
	__type(value, struct gc_group_cfg);
} cfg_groups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 256);    /* domainNumber 0..255 tam kapsanır (ör. ST 2059-2: 127) */
	__type(key, __u32);          /* domain numarası (ARRAY key her zaman u32) */
	__type(value, __u8);         /* 1 = izle */
} cfg_domains SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);          /* ingress ifindex */
	__type(value, __u8);         /* GC_LEG_* */
} cfg_leg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, GC_STAT__MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump(enum gc_stat s)
{
	__u32 k = s;
	__u64 *v = bpf_map_lookup_elem(&stats, &k);
	if (v) (*v)++;
}

/* ---- yardımcılar ---------------------------------------------------------- */

/* IEEE 1588 6+4 bayt timestamp -> ns (big-endian wire) */
static __always_inline __u64 ptp_ts_to_ns(const __u8 *p)
{
	__u64 sec = ((__u64)p[0] << 40) | ((__u64)p[1] << 32) | ((__u64)p[2] << 24) |
	            ((__u64)p[3] << 16) | ((__u64)p[4] << 8)  | (__u64)p[5];
	__u32 nsec = ((__u32)p[6] << 24) | ((__u32)p[7] << 16) | ((__u32)p[8] << 8) | (__u32)p[9];
	return sec * 1000000000ULL + nsec;
}

static __always_inline __u8 leg_for_ifindex(__u32 ifindex)
{
	__u8 *l = bpf_map_lookup_elem(&cfg_leg, &ifindex);
	return l ? *l : GC_LEG_UNKNOWN;
}

static __always_inline __u32 iat_bucket(__u64 dt_ns)
{
	__u32 oct = 0;
#pragma unroll
	for (int i = 0; i < 15; i++) {
		if (dt_ns >= (512ULL << i))
			oct = i + 1;
	}
	if (dt_ns >= (256ULL << 16))
		return GC_IAT_BUCKETS - 1;
	if (dt_ns < 256)
		return 0;
	return oct * 4 + ((dt_ns >> (oct + 6)) & 3);
}

/* ---- PTP ------------------------------------------------------------------ */

/* bpf_skb_load_bytes() istenen uzunluk paketin GERÇEK sonunu aşarsa
 * BAŞARISIZ olur (kısmi okuma yapmaz) — kısa mesajlar için sabit 64 bayt
 * istemek onları SESSİZCE düşürüyordu (gerçek ptp4l trafiğine karşı tcpdump
 * ile doğrulanmış bir hataydı). Bu yüzden sabit boylu okumalar büyükten
 * küçüğe denenir: 64 (Announce ve uzunlar), 56 (GRANT), 54 (REQUEST /
 * Delay_Resp), 50 (CANCEL / ACK_CANCEL), 44 (Sync / Follow_Up). Başarısız
 * okuma tamponu sıfırlar; yüklenen boydan sonrası hep sıfırdır. */
static __always_inline int load_ptp_header(struct __sk_buff *skb, __u32 l4_off,
                                           __u8 h[64])
{
	if (bpf_skb_load_bytes(skb, l4_off, h, 64) == 0)
		return 0;
	if (bpf_skb_load_bytes(skb, l4_off, h, 56) == 0)
		return 0;
	if (bpf_skb_load_bytes(skb, l4_off, h, 54) == 0)
		return 0;
	if (bpf_skb_load_bytes(skb, l4_off, h, 50) == 0)
		return 0;
	return bpf_skb_load_bytes(skb, l4_off, h, 44);
}

/* Signaling'in yalnız İLK TLV'si (bayt 44'ten) ayrıştırılır; offsetler
 * scripts/dev-capture-unicast.sh yakalamasıyla doğrulandı. */
static __always_inline void parse_signaling(const __u8 *h,
                                            struct gc_ptp_event *p)
{
	__u16 tlv = ((__u16)h[44] << 8) | h[45];

	/* 0x0004 REQUEST .. 0x0007 ACK_CANCEL */
	if (tlv < 4 || tlv > 7)
		return;
	p->sig_tlv_type = tlv;
	p->sig_msg_type = h[48] >> 4;
	if (tlv == 4 || tlv == 5) {
		p->sig_log_period = h[49];
		p->sig_duration_s = ((__u32)h[50] << 24) | ((__u32)h[51] << 16) |
		                    ((__u32)h[52] << 8) | (__u32)h[53];
	}
}

static __always_inline int handle_ptp(struct __sk_buff *skb, __u32 l4_off,
                                      __u8 transport)
{
	__u8 h[64] = {};
	if (load_ptp_header(skb, l4_off, h) < 0) {
		bump(GC_STAT_PARSE_DROP);
		return 0;
	}

	__u8 msg_type = h[0] & 0x0F;
	__u8 version  = h[1] & 0x0F;
	__u8 domain   = h[4];

	__u32 dk = domain;
	__u8 *watch = bpf_map_lookup_elem(&cfg_domains, &dk);
	if (!watch || !*watch)
		return 0;

	__u16 flag_field  = ((__u16)h[6] << 8) | h[7];
	__u16 sequence_id = ((__u16)h[30] << 8) | h[31];
	__u64 corr = ((__u64)h[8] << 56) | ((__u64)h[9] << 48) | ((__u64)h[10] << 40) |
	             ((__u64)h[11] << 32) | ((__u64)h[12] << 24) | ((__u64)h[13] << 16) |
	             ((__u64)h[14] << 8)  | (__u64)h[15];
	__u64 clk_id = ((__u64)h[20] << 56) | ((__u64)h[21] << 48) | ((__u64)h[22] << 40) |
	               ((__u64)h[23] << 32) | ((__u64)h[24] << 24) | ((__u64)h[25] << 16) |
	               ((__u64)h[26] << 8)  | (__u64)h[27];
	__u16 src_port = ((__u16)h[28] << 8) | h[29];

	/* per-source seq takibi (kayıp/tekrar) */
	struct gc_ptp_src *st = bpf_map_lookup_elem(&ptp_src_state, &clk_id);
	struct gc_ptp_src zero = {};
	if (!st) {
		bpf_map_update_elem(&ptp_src_state, &clk_id, &zero, BPF_NOEXIST);
		st = bpf_map_lookup_elem(&ptp_src_state, &clk_id);
	}
	if (st && msg_type < 16) {
		st->last_seq[msg_type] = sequence_id;
		st->seen[msg_type] = 1;
	}

	struct gc_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) { bump(GC_STAT_RB_FULL); return 0; }

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = GC_EV_PTP;
	e->ifindex = skb->ifindex;

	struct gc_ptp_event *p = &e->u.ptp;
	p->t_tai_ns = bpf_ktime_get_tai_ns();
	p->correction_field = corr;
	p->sequence_id = sequence_id;
	p->flag_field = flag_field;
	p->msg_type = msg_type;
	p->ptp_version = version;
	p->domain = domain;
	p->src_port_number = src_port;
	p->leg = leg_for_ifindex(skb->ifindex);
	p->two_step = (flag_field & 0x0200) ? 1 : 0;   /* twoStepFlag = bit 9 */
	p->transport = transport;
#pragma unroll
	for (int i = 0; i < 8; i++)
		p->src_clock_id[i] = h[20 + i];

	if (msg_type == GC_PTP_SYNC || msg_type == GC_PTP_FOLLOW_UP ||
	    msg_type == GC_PTP_DELAY_RESP) {
		p->origin_ts_ns = ptp_ts_to_ns(&h[34]);
	} else if (msg_type == GC_PTP_ANNOUNCE) {
		/* IEEE 1588-2019 §13.5 — offsetler doğrulanmalı */
		p->gm_priority1 = h[47];
		p->gm_clock_class = h[48];
		p->gm_clock_accuracy = h[49];
		p->gm_offset_scaled_log_variance = ((__u16)h[50] << 8) | h[51];
		p->gm_priority2 = h[52];
		p->gm_identity = ((__u64)h[53] << 56) | ((__u64)h[54] << 48) |
		                 ((__u64)h[55] << 40) | ((__u64)h[56] << 32) |
		                 ((__u64)h[57] << 24) | ((__u64)h[58] << 16) |
		                 ((__u64)h[59] << 8)  | (__u64)h[60];
		p->steps_removed = ((__u16)h[61] << 8) | h[62];
		p->time_source = h[63];
	} else if (msg_type == GC_PTP_SIGNALING) {
		parse_signaling(h, p);
	}

	bpf_ringbuf_submit(e, 0);
	bump(GC_STAT_PTP);
	return 0;
}

/* ---- RTP ---------------------------------------------------------------- */

static __always_inline int handle_rtp(struct __sk_buff *skb, __u32 l4_off,
                                      __u32 dst_be)
{
	struct gc_group_cfg *gc = bpf_map_lookup_elem(&cfg_groups, &dst_be);
	if (!gc)
		return 0;   /* yapılandırılmamış grup -> RTP değil, ilgilenme */

	__u8 r[12];
	if (bpf_skb_load_bytes(skb, l4_off, r, sizeof(r)) < 0) {
		bump(GC_STAT_PARSE_DROP);
		return 0;
	}
	if ((r[0] >> 6) != 2)   /* RTP version 2 */
		return 0;

	__u16 seq = ((__u16)r[2] << 8) | r[3];
	__u32 rtp_ts = ((__u32)r[4] << 24) | ((__u32)r[5] << 16) | ((__u32)r[6] << 8) | r[7];
	__u32 ssrc = ((__u32)r[8] << 24) | ((__u32)r[9] << 16) | ((__u32)r[10] << 8) | r[11];

	/* bacak: önce arayüz, yoksa grup yapılandırması */
	__u8 leg = leg_for_ifindex(skb->ifindex);
	if (leg == GC_LEG_UNKNOWN)
		leg = gc->leg;

	__u64 key = ((__u64)ssrc << 8) | leg;
	struct gc_rtp_state *s = bpf_map_lookup_elem(&rtp_ssrc_state, &key);
	if (!s) {
		bpf_map_update_elem(&rtp_ssrc_state, &key, &rtp_zero, BPF_NOEXIST);
		s = bpf_map_lookup_elem(&rtp_ssrc_state, &key);
		if (!s)
			return 0;
	}

	__u64 now = bpf_ktime_get_tai_ns();
	int advance = 1;
	if (s->have) {
		__u32 b = iat_bucket(now - s->last_arrival_ns);
		if (b < GC_IAT_BUCKETS)
			s->iat_hist[b]++;

		__u16 expected = s->last_seq + 1;
		__s16 diff = (__s16)(seq - expected);
		if (seq == s->last_seq) {
			s->dup++;
		} else if (diff > 0) {
			s->lost += diff;
		} else if (diff < 0 && diff > -1000) {
			/* geç gelen paket: kayıp değilmiş; beklenen seq geri sarılmaz */
			s->reorder++;
			if (s->lost)
				s->lost--;
			advance = 0;
		}
	}
	s->have = 1;
	s->essence = gc->essence;
	if (advance) {
		s->last_seq = seq;
		s->last_rtp_ts = rtp_ts;
		s->last_arrival_ns = now;
	}
	s->recv++;
	bump(GC_STAT_RTP);

	/* sayaçlar KÜMÜLATİF; pencere farkını userspace alır (core/src/rtp.rs) */
	return 0;
}

/* ---- giriş ------------------------------------------------------------- */

SEC("tc")
int gc_ingress(struct __sk_buff *skb)
{
	bump(GC_STAT_SEEN);

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;

	__u16 h_proto = bpf_ntohs(eth->h_proto);
	__u32 nh_off = sizeof(*eth);

	if (h_proto == GC_ETH_P_8021Q) {
		struct vlan_hdr { __be16 tci; __be16 proto; } *vh = data + nh_off;
		if ((void *)(vh + 1) > data_end)
			return TC_ACT_OK;
		h_proto = bpf_ntohs(vh->proto);
		nh_off += sizeof(*vh);
	}

	if (h_proto == GC_ETH_P_1588) {
		handle_ptp(skb, nh_off, /*transport=*/2);
		return TC_ACT_OK;
	}
	if (h_proto != GC_ETH_P_IP)
		return TC_ACT_OK;

	struct iphdr *ip = data + nh_off;
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_OK;
	if (ip->protocol != IPPROTO_UDP)
		return TC_ACT_OK;

	__u32 ihl = ip->ihl * 4;
	if (ihl < sizeof(*ip))
		return TC_ACT_OK;

	struct udphdr *udp = (void *)ip + ihl;
	if ((void *)(udp + 1) > data_end)
		return TC_ACT_OK;

	__u16 dport = bpf_ntohs(udp->dest);
	__u32 l4_off = nh_off + ihl + sizeof(*udp);

	if (dport == GC_PTP_EVENT_PORT || dport == GC_PTP_GENERAL_PORT)
		handle_ptp(skb, l4_off, /*transport=*/4);
	else
		handle_rtp(skb, l4_off, ip->daddr);

	return TC_ACT_OK;
}
