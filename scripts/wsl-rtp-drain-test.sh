#!/usr/bin/env bash
# GhostClock — tc.rs::drain_rtp uçtan uca doğrulama: gerçek RTP-benzeri
# multicast trafiği gönder, eBPF'in rtp_ssrc_state map'inde topladığını,
# daemon'un doğru drain edip kayıp/sırasızlık sayımı ürettiğini doğrula.
#
# İki-netns topolojisi (kendine-loopback multicast sorunundan kaçınmak için —
# bkz proje notları: veth self-loopback'te normal UDP soket teslimi
# güvenilmez, ama gerçek karşı-taraf trafiğinde TC ingress + soket ikisi de
# çalışıyor).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
source "$HOME/.cargo/env" 2>/dev/null || true

cleanup() {
	sudo kill "$GC_PID" 2>/dev/null
	sudo tc qdisc del dev veth-fw clsact 2>/dev/null
	sudo ip netns del ns-sender 2>/dev/null
	sudo ip link del veth-fw 2>/dev/null
}
trap cleanup EXIT

sudo ip netns del ns-sender 2>/dev/null
sudo ip link del veth-fw 2>/dev/null
sudo ip netns add ns-sender
sudo ip link add veth-fw type veth peer name veth-snd netns ns-sender
sudo ip link set veth-fw up
sudo ip netns exec ns-sender ip link set veth-snd up
sudo ip netns exec ns-sender ip link set lo up
sudo ip addr add 10.10.0.1/24 dev veth-fw
sudo ip netns exec ns-sender ip addr add 10.10.0.2/24 dev veth-snd
sudo ip route add 239.20.0.0/24 dev veth-fw 2>/dev/null
sudo ip netns exec ns-sender ip route add 239.20.0.0/24 dev veth-snd 2>/dev/null

BPFTOOL=""
if command -v bpftool >/dev/null 2>&1 && bpftool version >/dev/null 2>&1; then
	BPFTOOL=$(command -v bpftool)
else
	BPFTOOL=$(find /usr/lib -maxdepth 2 -name bpftool -type f 2>/dev/null | head -1)
fi
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
cargo build -p ghostclock-daemon 2>&1 | tail -20

cat > /tmp/gc-rtp-test.toml <<'EOF'
node_id = "rtp-drain-test"
ptp_domains = [0]
mode = "observe"
[[interfaces]]
name = "veth-fw"
leg = "a"
[[media_groups]]
group   = "239.20.0.10"
essence = "video"
leg     = "a"
[ptp4l]
uds_ro = "/tmp/nonexistent-ptp4lro"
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
prometheus_listen = "127.0.0.1:9979"
EOF

sudo env RUST_LOG=debug ./target/debug/ghostclockd --config /tmp/gc-rtp-test.toml > /tmp/gc-rtp.log 2>&1 &
GC_PID=$!
sleep 2

echo "=== ns-sender'dan 50 sentetik RTP paketi gönder (her 10.'da bir kayıp simüle) ==="
sudo ip netns exec ns-sender python3 "$ROOT/scripts/dev-rtp-sender.py" 239.20.0.10 5004 "" 50 10

sleep 3

echo "=== daemon RTP flush logları ==="
grep "RTP: ssrc" /tmp/gc-rtp.log

N=$(grep -c "RTP: ssrc" /tmp/gc-rtp.log)
echo
if [[ "$N" -gt 0 ]]; then
	echo "  [OK] drain_rtp $N kez gerçek RTP verisi işledi"
	TOTAL_LOST=$(grep "RTP: ssrc" /tmp/gc-rtp.log | grep -oP 'lost=\K[0-9]+' | paste -sd+ | bc)
	TOTAL_RECV=$(grep "RTP: ssrc" /tmp/gc-rtp.log | grep -oP 'recv=\K[0-9]+' | paste -sd+ | bc)
	[[ "$TOTAL_RECV" == 45 && "$TOTAL_LOST" == 8 ]] && echo "  [OK] sayaçlar birebir" || echo "  [FAIL] sayaç uyuşmazlığı"
	echo "  toplam recv=$TOTAL_RECV lost=$TOTAL_LOST (beklenen: recv=45 lost=8; her kayıp 2 seq atlar, sonuncusu görülemez)"
else
	echo "  [FAIL] drain_rtp hiç tetiklenmedi — bkz /tmp/gc-rtp.log"
	tail -30 /tmp/gc-rtp.log
fi
