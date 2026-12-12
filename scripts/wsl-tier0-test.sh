#!/usr/bin/env bash
# GhostClock — Tier 0 uçtan uca doğrulama: gerçek ptp4l'e GERÇEK AF_UNIX
# soketiyle bağlanıp (core/src/ptp4l_client.rs), TIME_STATUS_NP/CURRENT_DATA_SET/
# PARENT_DATA_SET/PORT_DATA_SET çekip Health Engine'e besliyor mu?
#
# Kontrol sinyali: `ghostclock_offset_confidence_ns` — Tier0 bağlı değilse
# i64::MAX'a yakın dev bir sayı (örnek yok demek); bağlıysa küçük bir sayı
# (gerçek örnek var demek). Ayrıca `pmc` ile bağımsız GM kimliği/kalitesi
# karşılaştırılır.
#
# Kullanım (repo kökünden, WSL2/Ubuntu içinde): bash scripts/wsl-tier0-test.sh
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
IFACE="${1:-veth-fw}"
FAILED=0

cleanup() {
	sudo kill "$GC_PID" 2>/dev/null
	sudo pkill -f "ptp4l -i $IFACE" 2>/dev/null
	sudo tc qdisc del dev "$IFACE" clsact 2>/dev/null
	sudo ip link del "$IFACE" 2>/dev/null
}
trap cleanup EXIT

sudo ip link del "$IFACE" 2>/dev/null
# Basit bir veth (peer'siz kullanılabilir) — eth0'a dokunmadan izole bir
# arayüz. ptp4l tek başına bu arayüzde GM olur (BMCA, karşı taraf yok).
sudo ip link add "$IFACE" type veth peer name "${IFACE}-peer" 2>/dev/null
sudo ip link set "$IFACE" up
sudo ip link set "${IFACE}-peer" up 2>/dev/null

sudo pkill -f "ptp4l -i $IFACE" 2>/dev/null
sleep 1
sudo ptp4l -i "$IFACE" -S --free_running 1 -m -l 6 > /tmp/gc-tier0-gm.log 2>&1 &
sleep 3

BPFTOOL=""
if command -v bpftool >/dev/null 2>&1 && bpftool version >/dev/null 2>&1; then
	BPFTOOL=$(command -v bpftool)
else
	BPFTOOL=$(find /usr/lib -maxdepth 2 -name bpftool -type f 2>/dev/null | head -1)
fi
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
cargo build -p ghostclock-daemon 2>&1 | tail -20

cat > /tmp/gc-tier0-test.toml <<EOF
node_id = "tier0-test"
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
prometheus_listen = "127.0.0.1:9977"
EOF

sudo ./target/debug/ghostclockd --config /tmp/gc-tier0-test.toml > /tmp/gc-tier0.log 2>&1 &
GC_PID=$!
sleep 5

echo "=== ground truth: pmc GET PARENT_DATA_SET (bağımsız) ==="
sudo pmc -u -b 0 -s /var/run/ptp4l 'GET PARENT_DATA_SET' 2>&1 | grep -E "grandmasterIdentity|gm.ClockClass"

echo "=== daemon log (hata var mı?) ==="
tail -10 /tmp/gc-tier0.log

echo "=== ghostclock metrikleri ==="
curl -s http://127.0.0.1:9977/metrics | grep '^ghostclock_' | grep -v '^#'

CONF=$(curl -s http://127.0.0.1:9977/metrics | grep '^ghostclock_offset_confidence_ns' | grep -oP '\}\s+\K[0-9]+')
echo
if [[ -n "$CONF" && "$CONF" -lt 100000 ]]; then
	echo "  [OK] offset_confidence_ns=$CONF (küçük) — Tier 0 GERÇEKTEN veri veriyor"
else
	echo "  [FAIL] offset_confidence_ns=$CONF — Tier 0 bağlanamamış görünüyor (bkz /tmp/gc-tier0.log)"
	FAILED=1
fi

# PORT_STATS_NP / PORT_SERVICE_STATS_NP sayaçları (salt-okunur UDS üzerinden).
sleep 3
METRICS=$(curl -s http://127.0.0.1:9977/metrics)
TXSYNC=$(grep '^ghostclock_ptp4l_tx_msgs_total' <<<"$METRICS" | grep 'msg_type="sync"' | awk '{print $NF}')
if ((${TXSYNC:-0} > 0)); then
	echo "  [OK] ptp4l tx sync sayacı=$TXSYNC"
else
	echo "  [FAIL] ghostclock_ptp4l_tx_msgs_total{msg_type=\"sync\"}=${TXSYNC:-yok}"
	FAILED=1
fi
if grep '^ghostclock_ptp4l_timeouts_total' <<<"$METRICS"; then
	echo "  [OK] ptp4l zaman aşımı sayaçları dışa aktarılıyor"
else
	echo "  [FAIL] ghostclock_ptp4l_timeouts_total yok"
	FAILED=1
fi
exit "$FAILED"
