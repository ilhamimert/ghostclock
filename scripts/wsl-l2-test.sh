#!/usr/bin/env bash
# Uçtan uca L2: gerçek ajan (eBPF) -> mTLS -> korelasyon -> olay + denetim kaydı.
# Arıza: akan RTP akışı kesilir; ajan DEGRADED olur, L2 olayı açar.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
source "$HOME/.cargo/env" 2>/dev/null || true
W=$(mktemp -d)
GC_PID=""; L2_PID=""; SND_PID=""
cleanup() {
	sudo kill $GC_PID $SND_PID 2>/dev/null
	kill $L2_PID 2>/dev/null
	sudo tc qdisc del dev veth-fw clsact 2>/dev/null
	sudo ip netns del ns-sender 2>/dev/null
	sudo ip link del veth-fw 2>/dev/null
}
trap cleanup EXIT

cargo build -p ghostclock-daemon -p ghostclock-correlator 2>&1 | tail -1
bash scripts/gen-certs.sh "$W/tls" correlator l2-node >/dev/null

sudo ip netns del ns-sender 2>/dev/null; sudo ip link del veth-fw 2>/dev/null
sudo ip netns add ns-sender
sudo ip link add veth-fw type veth peer name veth-snd netns ns-sender
sudo ip link set veth-fw up
sudo ip netns exec ns-sender ip link set veth-snd up
sudo ip addr add 10.10.0.1/24 dev veth-fw
sudo ip netns exec ns-sender ip addr add 10.10.0.2/24 dev veth-snd
sudo ip netns exec ns-sender ip route add 239.20.0.0/24 dev veth-snd

cat > "$W/l2.toml" <<CFG
listen = "127.0.0.1:9990"
prometheus_listen = "127.0.0.1:9981"
audit_log = "$W/audit.jsonl"
[tls]
ca = "$W/tls/ca.pem"
cert = "$W/tls/correlator.pem"
key = "$W/tls/correlator.key"
[[topology.switches]]
id = "leaf-a1"
[[topology.nodes]]
id = "l2-node"
leg_a = "leaf-a1"
CFG
cat > "$W/node.toml" <<CFG
node_id = "l2-node"
ptp_domains = [0]
mode = "advisory"
[[interfaces]]
name = "veth-fw"
leg = "a"
[[media_groups]]
group = "239.20.0.10"
essence = "audio"
leg = "a"
# Python göndericisinin WSL2'deki aralık titreşimi ms mertebesinde; bu test
# akış kesilmesini sınar, PDV sınırını değil (o core testlerinde).
[essence_limits.audio]
max_pdv_ns = 100000000
max_lost = 0
[ptp4l]
uds_ro = "/tmp/nonexistent-ptp4lro"
[export]
prometheus_listen = "127.0.0.1:9982"
[export.l2]
endpoint = "127.0.0.1:9990"
server_name = "correlator"
ca = "$W/tls/ca.pem"
cert = "$W/tls/l2-node.pem"
key = "$W/tls/l2-node.key"
CFG

./target/debug/ghostclock-correlator --config "$W/l2.toml" > "$W/l2.log" 2>&1 &
L2_PID=$!
sleep 1
sudo ./target/debug/ghostclockd --config "$W/node.toml" > "$W/node.log" 2>&1 &
GC_PID=$!
sleep 2
sudo ip netns exec ns-sender python3 "$ROOT/scripts/dev-rtp-sender.py" 239.20.0.10 5004 "" 600 0 &
SND_PID=$!
sleep 4
grep -q "opened" "$W/l2.log" && echo "  [FAIL] sağlıklı akışta olay açıldı" || echo "  [OK] sağlıklı akışta olay yok"
echo "-- akış bitiyor"
sleep 7
grep -q "opened: Host @ l2-node/A" "$W/l2.log" && echo "  [OK] akış kesilince L2 olayı açtı" || { echo "  [FAIL] olay yok"; tail -15 "$W/node.log" "$W/l2.log"; }
./target/debug/ghostclock-correlator --verify-audit "$W/audit.jsonl" >/dev/null 2>&1 && [[ -s "$W/audit.jsonl" ]] \
	&& echo "  [OK] denetim kaydı zinciri sağlam" || echo "  [FAIL] denetim kaydı"
curl -s http://127.0.0.1:9981/metrics | grep -q "^ghostclock_incidents_open 1" && echo "  [OK] incidents_open=1" || echo "  [FAIL] metrik"
grep "olay #" "$W/l2.log" | head -3
