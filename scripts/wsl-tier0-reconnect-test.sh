#!/usr/bin/env bash
# GhostClock — Tier 0 periyodik yeniden bağlanma doğrulaması: daemon ptp4l
# YOKKEN başlar (Tier 0 = None), sonra ptp4l başlatılır, daemon otomatik
# olarak yeniden bağlanıp veri akıtmaya başlamalı (10 sn retry periyodu).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
source "$HOME/.cargo/env" 2>/dev/null || true
IFACE="${1:-veth-fw}"

cleanup() {
	sudo kill "$GC_PID" 2>/dev/null
	sudo pkill -f "ptp4l -i $IFACE" 2>/dev/null
	sudo tc qdisc del dev "$IFACE" clsact 2>/dev/null
	sudo ip link del "$IFACE" 2>/dev/null
}
trap cleanup EXIT

sudo ip link del "$IFACE" 2>/dev/null
sudo ip link add "$IFACE" type veth peer name "${IFACE}-peer" 2>/dev/null
sudo ip link set "$IFACE" up
sudo ip link set "${IFACE}-peer" up 2>/dev/null

BPFTOOL=""
if command -v bpftool >/dev/null 2>&1 && bpftool version >/dev/null 2>&1; then
	BPFTOOL=$(command -v bpftool)
else
	BPFTOOL=$(find /usr/lib -maxdepth 2 -name bpftool -type f 2>/dev/null | head -1)
fi
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
cargo build -p ghostclock-daemon 2>&1 | tail -20

cat > /tmp/gc-reconnect-test.toml <<EOF
node_id = "reconnect-test"
ptp_domains = [0]
mode = "observe"
[[interfaces]]
name = "$IFACE"
leg = "unknown"
[ptp4l]
uds_ro = "/var/run/ptp4lro"
poll_hz = 2.0
[thresholds]
suspect_offset_ns = 500
degraded_offset_ns = 1000
critical_offset_ns = 2000
suspect_consecutive = 5
degraded_hold_ms = 100
tier_disagree_ns = 200
st2022_7_buffer_ns = 10000
st2022_7_guard_ns = 2000
failback_hold_ms = 30000
[export]
prometheus_listen = "127.0.0.1:9980"
EOF

echo "=== 1) daemon'u ptp4l YOKKEN başlat ==="
sudo env RUST_LOG=info ./target/debug/ghostclockd --config /tmp/gc-reconnect-test.toml > /tmp/gc-reconnect.log 2>&1 &
GC_PID=$!
sleep 3
grep -q "bağlanamadı" /tmp/gc-reconnect.log && echo "  [OK] beklenen: Tier 0 başlangıçta yok" || echo "  [WARN] beklenmeyen ilk log"

echo "=== 2) şimdi ptp4l'i başlat (~12 sn retry bekleniyor) ==="
sudo ptp4l -i "$IFACE" -S -m -l 6 > /tmp/gc-reconnect-gm.log 2>&1 &
sleep 13

echo "=== daemon log (yeniden bağlanma satırı var mı?) ==="
grep -E "bağlandı|bağlanamadı" /tmp/gc-reconnect.log

if grep -q "Tier 0 .* bağlandı" /tmp/gc-reconnect.log; then
	echo "  [OK] Tier 0 otomatik olarak yeniden bağlandı"
else
	echo "  [FAIL] yeniden bağlanma görülmedi"
	tail -20 /tmp/gc-reconnect.log
fi
