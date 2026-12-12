#!/usr/bin/env bash
# Gerçek ptp4l unicast pazarlığından Signaling paketlerini yakalar
# (BPF ve msg_health için bayt offsetlerinin kaynağı).
# Topoloji: GM ns-gm içinde (10.20.0.2), istemci kök ağ alanında veth-fw (10.20.0.1).
# Kullanım (WSL): bash scripts/dev-capture-unicast.sh
# Çıktı: /tmp/gc-unicast.txt (ayrıca stdout)
#
# GÜVENLİK: istemci ptp4l MUTLAKA free_running 1 ile çalışır; yoksa WSL
# sanal makinesinin saatini adımlar.
set -uo pipefail

GM_CFG=/tmp/gc-uc-gm.cfg
CLI_CFG=/tmp/gc-uc-cli.cfg
OUT=/tmp/gc-unicast.txt

cleanup() {
	sudo pkill -f "ptp4l -i veth-gm" 2>/dev/null
	sudo pkill -f "ptp4l -S -f $CLI_CFG" 2>/dev/null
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
sudo ip addr add 10.20.0.1/24 dev veth-fw
sudo ip netns exec ns-gm ip addr add 10.20.0.2/24 dev veth-gm

cat >"$GM_CFG" <<'EOF'
[global]
unicast_listen 1
EOF

cat >"$CLI_CFG" <<'EOF'
[global]
clientOnly 1
free_running 1
uds_address /var/run/gc-cli
uds_ro_address /var/run/gc-cli-ro
[unicast_master_table]
table_id 1
logQueryInterval 2
UDPv4 10.20.0.2
[veth-fw]
unicast_master_table 1
EOF

sudo ip netns exec ns-gm ptp4l -i veth-gm -S -f "$GM_CFG" -m -l 6 >/tmp/gc-uc-gm.log 2>&1 &
for _ in $(seq 1 40); do
	grep -q "assuming the grand master role" /tmp/gc-uc-gm.log 2>/dev/null && break
	sleep 1
done

sudo timeout 60 tcpdump -i veth-fw -n -xx -c 40 'udp port 320' >"$OUT" 2>/tmp/gc-uc-tcpdump.log &
DUMP_PID=$!
sleep 2
sudo ptp4l -S -f "$CLI_CFG" -m -l 6 >/tmp/gc-uc-cli.log 2>&1 &
wait "$DUMP_PID"

echo "=== istemci günlüğü (son satırlar) ===" >&2
tail -8 /tmp/gc-uc-cli.log >&2
cat /tmp/gc-uc-tcpdump.log >&2
cat "$OUT"
