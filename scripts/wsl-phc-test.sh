#!/usr/bin/env bash
# GhostClock — phc2sys izleme: ghostclock_phc2sys_offset_ns, bağımsız
# `phc_ctl cmp` ölçümüyle karşılaştırılır.
#
# İŞARET: `phc_ctl cmp` CLOCK_REALTIME − PHC yazar (strace ile ham
# PTP_SYS_OFFSET örneklerinden doğrulandı); ajan metriği PHC − CLOCK_REALTIME'dır.
# Yani beklenen: metrik ≈ −phc_ctl.
#
# SINIR: WSL'deki /dev/ptp0 Hyper-V sanal saatidir, NIC PHC'si DEĞİL.
set -uo pipefail
source "$(dirname "$0")/wsl-lib.sh"
trap gc_cleanup EXIT
PHC=${1:-/dev/ptp0}
TOLERANCE_NS=100000

start_agent() { # <utc_offset_s>
	gc_write_config /tmp/gc-phc.toml veth-fw 9982 /tmp/nonexistent-ptp4lro <<CFG
phc = "$PHC"
[phc]
utc_offset_s = $1
CFG
	sudo "$GC_BIN" --config /tmp/gc-phc.toml >/tmp/gc-phc.log 2>&1 &
	GC_PIDS+=($!)
	sleep 4
}

metric() {
	gc_value ghostclock_phc2sys_offset_ns "$(curl -s --max-time 2 http://127.0.0.1:9982/metrics)"
}

gc_build_daemon
gc_setup_links
echo "saat adı: $(cat "/sys/class/ptp/$(basename "$PHC")/clock_name")"

start_agent 0
OURS=$(metric)
THEIRS=$(sudo phc_ctl "$PHC" cmp 2>&1 | grep -oP 'CLOCK_REALTIME is \K-?[0-9]+')
echo "ajan (PHC-sys): ${OURS:-yok} ns ; phc_ctl (sys-PHC): ${THEIRS:-yok} ns"
if [[ -n "$OURS" && -n "$THEIRS" ]]; then
	DIFF=$((${OURS%.*} + THEIRS))
	((${DIFF#-} <= TOLERANCE_NS)) && gc_ok "uyum: |fark| = ${DIFF#-} ns" ||
		gc_fail "uyumsuz: |fark| = ${DIFF#-} ns"
else
	gc_fail "ölçüm alınamadı"
	tail -10 /tmp/gc-phc.log
fi
DELAY=$(gc_value ghostclock_phc_read_delay_ns "$(curl -s --max-time 2 http://127.0.0.1:9982/metrics)")
echo "okuma gecikmesi: ${DELAY:-yok} ns"
gc_stop_daemons

# utc_offset_s düşülüyor mu: 37 s ile aynı ölçüm -37e9 civarında olmalı.
start_agent 37
SHIFTED=$(metric)
echo "utc_offset_s=37 ile: ${SHIFTED:-yok} ns"
awk -v v="${SHIFTED:-0}" 'BEGIN { d = v + 37e9; exit !(d < 1e6 && d > -1e6) }' &&
	gc_ok "TAI-UTC ofseti düşülüyor" || gc_fail "TAI-UTC ofseti beklenen gibi değil"
gc_exit
