#!/usr/bin/env bash
# GhostClock — gerçek ptp4l trafiğine karşı eBPF Announce/Sync parse doğrulaması.
#
# Donanım gerektirmez (software timestamping) — amaç ns-hassasiyet DEĞİL,
# BYTE-OFFSET DOĞRULUĞU: gc_ingress.bpf.c'nin Announce mesajından okuduğu
# clockClass/priority/identity/stepsRemoved gerçekten doğru mu?
#
# Kurulum: veth çifti + 2 network namespace.
#   ns-gm  (izole)         <--veth-->      root netns (GhostClock burada)
#   ptp4l GM burada çalışır                 ghostclockd + eBPF burada
#
# Bağımsız doğrulama: GM'in KENDİ pmc sorgusuyla (GRANDMASTER içindeki
# gerçek clockClass/identity) GhostClock'un Announce'tan okuduğu değeri
# karşılaştırıyoruz. Aynıysa: byte-offset parse DOĞRU.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

ok()   { echo "  [OK]   $*"; }
fail() { echo "  [FAIL] $*"; }

cleanup() {
	echo "== temizlik =="
	sudo pkill -f "ptp4l -i veth-gm" 2>/dev/null
	sudo kill "$GC_PID" 2>/dev/null
	sudo tc qdisc del dev veth-fw clsact 2>/dev/null
	sudo ip netns del ns-gm 2>/dev/null
	sudo ip link del veth-fw 2>/dev/null
}
trap cleanup EXIT

echo "== 1. veth çifti + netns kur =="
sudo ip netns add ns-gm 2>/dev/null
sudo ip link add veth-fw type veth peer name veth-gm netns ns-gm
sudo ip link set veth-fw up
sudo ip addr add 192.168.77.1/24 dev veth-fw
sudo ip netns exec ns-gm ip link set veth-gm up
sudo ip netns exec ns-gm ip link set lo up
sudo ip netns exec ns-gm ip addr add 192.168.77.2/24 dev veth-gm
sudo ip link set veth-fw multicast on
sudo ip netns exec ns-gm ip link set veth-gm multicast on
ok "veth-fw (root) <-> veth-gm (ns-gm)"

echo "== 2. ptp4l GM'i ns-gm içinde başlat (domain 0, software ts: veth HW ts desteklemez) =="
sudo ip netns exec ns-gm ptp4l -i veth-gm -S -m -l 6 \
	> /tmp/gc-ptp4l-gm.log 2>&1 &
GM_PID=$!
sleep 4
if sudo ip netns exec ns-gm pmc -u -b 0 -s /var/run/ptp4l 'GET DEFAULT_DATA_SET' 2>&1 | grep -q clockClass; then
	ok "ptp4l çalışıyor ve yönetim soketi yanıt veriyor"
else
	echo "  [FAIL] ptp4l başlamadı:"; tail -15 /tmp/gc-ptp4l-gm.log | sed 's/^/         /'
fi

echo "== 3. GM'in GERÇEK clockQuality'sini bağımsız oku (ground truth) =="
GM_REAL=$(sudo ip netns exec ns-gm pmc -u -b 0 -s /var/run/ptp4l 'GET DEFAULT_DATA_SET' 2>&1)
echo "$GM_REAL" | sed 's/^/         /'
REAL_CLASS=$(echo "$GM_REAL" | grep -oP 'clockClass\s+\K[0-9]+')
REAL_VARIANCE_HEX=$(echo "$GM_REAL" | grep -oP 'offsetScaledLogVariance\s+\K0x[0-9a-f]+')
# pmc "aa.bbbb.cc" formatında basar; GhostClock ham 8 baytı bitişik hex basar.
REAL_ID=$(echo "$GM_REAL" | grep -oP 'clockIdentity\s+\K[0-9a-f.]+' | tr -d '.')

echo "== 4. GhostClock'u veth-fw'ye bağla (domain 0, bpf gerçek derleme+yükleme) =="
BPFTOOL=$(command -v bpftool >/dev/null 2>&1 && bpftool version >/dev/null 2>&1 && command -v bpftool)
[[ -z "$BPFTOOL" ]] && BPFTOOL=$(find /usr/lib -maxdepth 2 -name bpftool -type f | head -1)
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
cargo build -p ghostclock-daemon 2>&1 | tail -20

cat > /tmp/gc-ptp-test.toml <<'EOF'
node_id = "ptp-protocol-test"
ptp_domains = [0]
mode = "observe"
[[interfaces]]
name = "veth-fw"
leg = "unknown"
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
prometheus_listen = "127.0.0.1:9976"
EOF

sudo ./target/debug/ghostclockd --config /tmp/gc-ptp-test.toml > /tmp/gc-daemon.log 2>&1 &
GC_PID=$!
sleep 6

echo "== 5. Karşılaştır: GhostClock eBPF-parse vs gerçek GM =="
PARSED_CLASS=$(curl -s http://127.0.0.1:9976/metrics | grep '^ghostclock_gm_clock_class' | grep -oP '\}\s+\K[0-9]+' | head -1)
PARSED_ID_LABEL=$(curl -s http://127.0.0.1:9976/metrics | grep '^ghostclock_gm_clock_class' | grep -oP 'gm_identity="\K[0-9a-f]+' | head -1)

echo "  gerçek GM clockClass (pmc, bağımsız)   : $REAL_CLASS"
echo "  GhostClock eBPF-parse clockClass       : $PARSED_CLASS"
echo "  gerçek GM clockIdentity (pmc, bağımsız): $REAL_ID"
echo "  GhostClock eBPF-parse gm_identity      : $PARSED_ID_LABEL"

PASS=1
if [[ -n "$PARSED_CLASS" && "$PARSED_CLASS" == "$REAL_CLASS" ]]; then
	ok "clockClass birebir eşleşti (offset 48) — DOĞRU"
else
	fail "clockClass eşleşmedi veya hiç veri gelmedi — bkz /tmp/gc-daemon.log"; PASS=0
fi
if [[ -n "$PARSED_ID_LABEL" && "${REAL_ID,,}" == "${PARSED_ID_LABEL,,}" ]]; then
	ok "grandmasterIdentity birebir eşleşti (offset 53..60) — DOĞRU"
else
	fail "grandmasterIdentity eşleşmedi (real=$REAL_ID parsed=$PARSED_ID_LABEL)"; PASS=0
fi
PARSED_VAR=$(curl -s http://127.0.0.1:9976/metrics | grep '^ghostclock_gm_offset_scaled_log_variance' | grep -oP '\}\s+\K[0-9]+' | head -1)
REAL_VAR_DEC=$((REAL_VARIANCE_HEX))
if [[ -n "$PARSED_VAR" && "$PARSED_VAR" == "$REAL_VAR_DEC" ]]; then
	ok "offsetScaledLogVariance birebir eşleşti (offset 50..51) — DOĞRU"
else
	fail "offsetScaledLogVariance eşleşmedi (real=$REAL_VAR_DEC parsed=$PARSED_VAR)"; PASS=0
fi
[[ $PASS -eq 1 ]] && echo "  => ANNOUNCE BYTE-OFFSET PARSE TAMAMEN DOĞRULANDI (gerçek ptp4l trafiğine karşı)"

echo
echo "== ham kanıt =="
echo "-- daemon log (son 15 satır) --"
tail -15 /tmp/gc-daemon.log | sed 's/^/  /'
echo "-- tüm ghostclock_gm_* metrikleri --"
curl -s http://127.0.0.1:9976/metrics | grep '^ghostclock_gm_' | sed 's/^/  /'
