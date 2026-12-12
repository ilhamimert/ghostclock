#!/usr/bin/env bash
# GhostClock — Tier 1 uçtan uca doğrulama: kendi SO_TIMESTAMPING soketimiz
# (hwts.rs) gerçek Sync paketini yakalayıp SyncCorrelator'ın çözdüğü t1 ile
# birleştirip bağımsız bir offset hesaplıyor mu?
#
# İki-netns topolojisi (GM ns-gm'de, GhostClock root netns'te veth-fw'de) —
# proje notları: tek-arayüzlü kendine-loopback multicast senaryosunda normal
# UDP soket teslimi güvenilmez değil (TC ingress görüyor ama socket recvmsg
# görmüyor); GERÇEK karşı-taraf trafiğinde (iki netns) ikisi de çalışıyor
# (RTP drain testiyle doğrulandı — bkz wsl-rtp-drain-test.sh).
#
# WSL2/sanal NIC'te yalnız SOFTWARE zaman damgası mümkün (HW yok). Donanım
# (Hardware) yolu gerçek PHC'li NIC gerektirir (§14).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
source "$HOME/.cargo/env" 2>/dev/null || true

cleanup() {
	sudo kill "$GC_PID" 2>/dev/null
	sudo pkill -f "ptp4l -i veth-gm" 2>/dev/null
	sudo tc qdisc del dev veth-fw clsact 2>/dev/null
	sudo ip netns del ns-gm 2>/dev/null
	sudo ip link del veth-fw 2>/dev/null
}
trap cleanup EXIT

sudo ip netns del ns-gm 2>/dev/null
sudo ip link del veth-fw 2>/dev/null
sudo ip netns add ns-gm
sudo ip link add veth-fw type veth peer name veth-gm netns ns-gm
sudo ip link set veth-fw up
sudo ip netns exec ns-gm ip link set veth-gm up
sudo ip netns exec ns-gm ip link set lo up
# GM'in kaynak adresi yoksa paketler 0.0.0.0'dan çıkar ve IP yığını düşürür.
sudo ip addr add 10.20.0.1/24 dev veth-fw
sudo ip netns exec ns-gm ip addr add 10.20.0.2/24 dev veth-gm

sudo ip netns exec ns-gm ptp4l -i veth-gm -S -m -l 6 > /tmp/gc-tier1-gm.log 2>&1 &
echo "ptp4l MASTER olmasını bekliyor..."
for i in $(seq 1 40); do
	grep -q "assuming the grand master role" /tmp/gc-tier1-gm.log 2>/dev/null && break
	sleep 1
done
tail -3 /tmp/gc-tier1-gm.log

BPFTOOL=""
if command -v bpftool >/dev/null 2>&1 && bpftool version >/dev/null 2>&1; then
	BPFTOOL=$(command -v bpftool)
else
	BPFTOOL=$(find /usr/lib -maxdepth 2 -name bpftool -type f 2>/dev/null | head -1)
fi
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
cargo build -p ghostclock-daemon 2>&1 | tail -20

cat > /tmp/gc-tier1-test.toml <<'EOF'
node_id = "tier1-test"
ptp_domains = [0]
mode = "observe"
[[interfaces]]
name = "veth-fw"
leg = "unknown"
[ptp4l]
uds_ro = "/tmp/nonexistent-ptp4lro"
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
prometheus_listen = "127.0.0.1:9978"
EOF

sudo env RUST_LOG=debug ./target/debug/ghostclockd --config /tmp/gc-tier1-test.toml > /tmp/gc-tier1.log 2>&1 &
GC_PID=$!
sleep 16

echo "=== msg_type dağılımı (0x0=Sync 0x8=FollowUp 0xb=Announce) ==="
grep -oP 'msg_type=\K0x[0-9a-f]+' /tmp/gc-tier1.log | sort | uniq -c

echo "=== Tier1 debug satırları (varsa) ==="
grep "Tier1:" /tmp/gc-tier1.log | head -10

# t2=0 / "None" damgalı eşleşme başarı sayılmaz.
N=$(grep "Tier1:" /tmp/gc-tier1.log | grep -cE "Software|Hardware")
echo
if [[ "$N" -gt 0 ]]; then
	echo "  [OK] Tier 1 $N kez gerçek t1/t2 eşleştirdi ve bağımsız offset hesapladı"
else
	echo "  [FAIL] Tier 1 hiç tetiklenmedi — bkz /tmp/gc-tier1.log"
	echo "-- daemon log (son 20 satır) --"
	tail -20 /tmp/gc-tier1.log
fi
