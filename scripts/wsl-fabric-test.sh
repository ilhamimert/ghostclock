#!/usr/bin/env bash
# Uçtan uca fabric: UDP syslog -> ghostclock-fabric -> mTLS -> korelasyon.
# Ayrıca `send` alt komutu ve SIGTERM ile temiz kapanış sınanır. sudo gerekmez.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
source "$HOME/.cargo/env" 2>/dev/null || true
W=$(mktemp -d)
L2_PID=""; FAB_PID=""; FAILED=0
cleanup() {
	kill $FAB_PID $L2_PID 2>/dev/null
	rm -rf "$W"
}
trap cleanup EXIT
ok() { echo "  [OK] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }
# $1 = metrik portu, $2 = tam metrik satırı
expect() {
	if curl -s "http://127.0.0.1:$1/metrics" | grep -qxF "$2"; then ok "$2"; else fail "beklenen metrik yok: $2"; fi
}

cargo build -p ghostclock-fabric -p ghostclock-correlator 2>&1 | tail -1
[[ -x target/debug/ghostclock-fabric && -x target/debug/ghostclock-correlator ]] || { fail "derleme"; exit 1; }
bash scripts/gen-certs.sh "$W/tls" correlator fabric-collector >/dev/null

cat > "$W/l2.toml" <<CFG
listen = "127.0.0.1:9990"
prometheus_listen = "127.0.0.1:9983"
audit_log = "$W/audit.jsonl"
fabric_sources = ["fabric-collector"]
[tls]
ca = "$W/tls/ca.pem"
cert = "$W/tls/correlator.pem"
key = "$W/tls/correlator.key"
[[topology.switches]]
id = "leaf-a1"
CFG
cat > "$W/fabric.toml" <<CFG
source = "fabric-collector"
listen_syslog = "127.0.0.1:5514"
prometheus_listen = "127.0.0.1:9985"
[l2]
endpoint = "127.0.0.1:9990"
server_name = "correlator"
ca = "$W/tls/ca.pem"
cert = "$W/tls/fabric-collector.pem"
key = "$W/tls/fabric-collector.key"
[[switches]]
id = "leaf-a1"
addrs = ["127.0.0.1"]
[[rules]]
contains = "changed state to down"
kind = "link-down"
CFG

./target/debug/ghostclock-fabric --config "$W/fabric.toml" --check >/dev/null 2>&1 && ok "--check" || fail "--check"
./target/debug/ghostclock-correlator --config "$W/l2.toml" > "$W/l2.log" 2>&1 &
L2_PID=$!
./target/debug/ghostclock-fabric --config "$W/fabric.toml" > "$W/fabric.log" 2>&1 &
FAB_PID=$!
sleep 1

syslog() { printf '%s' "$1" > /dev/udp/127.0.0.1/5514; sleep 0.3; }
syslog '<187>Ethernet1, changed state to down'
syslog '<187>Ethernet1, changed state to down'
syslog '<189>Configured from console'
sleep 1
expect 9985 'ghostclock_fabric_received_total 3'
expect 9985 'ghostclock_fabric_emitted_total{kind="link-down"} 1'
expect 9985 'ghostclock_fabric_dropped_total{reason="duplicate"} 1'
expect 9985 'ghostclock_fabric_dropped_total{reason="no_rule"} 1'
expect 9983 'ghostclock_fabric_events_total{source="fabric-collector"} 1'

./target/debug/ghostclock-fabric --config "$W/fabric.toml" send --switch leaf-a1 --kind planned-change \
	>/dev/null 2>&1 && ok "send çıkış kodu 0" || fail "send"
sleep 1
expect 9983 'ghostclock_fabric_events_total{source="fabric-collector"} 2'

kill -TERM "$FAB_PID"
wait "$FAB_PID" && ok "SIGTERM ile temiz kapanış" || fail "SIGTERM çıkış kodu"
FAB_PID=""

if [[ $FAILED -ne 0 ]]; then
	echo "-- fabric.log"; tail -15 "$W/fabric.log"
	echo "-- l2.log"; tail -15 "$W/l2.log"
fi
exit $FAILED
