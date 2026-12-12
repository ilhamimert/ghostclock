#!/usr/bin/env bash
set -uo pipefail
cleanup() {
	sudo pkill -f "ptp4l -i veth-gm" 2>/dev/null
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

sudo ip netns exec ns-gm ptp4l -i veth-gm -S -m -l 6 > /tmp/gm.log 2>&1 &
sleep 3

OUT=/tmp/proto_dump.txt
> "$OUT"

capture() {
	local name="$1" query="$2"
	echo "===== $name =====" >> "$OUT"
	echo "-- pretty (ground truth) --" >> "$OUT"
	sudo ip netns exec ns-gm pmc -u -b 0 -s /var/run/ptp4l "$query" >> "$OUT" 2>&1
	echo "-- raw --" >> "$OUT"
	sudo ip netns exec ns-gm strace -e trace=network -s 2000 -x \
		pmc -u -b 0 -s /var/run/ptp4l "$query" > /tmp/_strace_raw.txt 2>&1
	grep -E "sendto\(|recvfrom\(" /tmp/_strace_raw.txt | while read -r line; do
		hexpart=$(echo "$line" | grep -oP '"\K[^"]+(?=")')
		if echo "$line" | grep -q "sendto("; then
			echo "REQ:${hexpart}" >> "$OUT"
		else
			echo "RESP:${hexpart}" >> "$OUT"
		fi
	done
	echo >> "$OUT"
}

capture DEFAULT_DATA_SET "GET DEFAULT_DATA_SET"
capture TIME_STATUS_NP   "GET TIME_STATUS_NP"
capture CURRENT_DATA_SET "GET CURRENT_DATA_SET"
capture PARENT_DATA_SET  "GET PARENT_DATA_SET"
capture PORT_DATA_SET    "GET PORT_DATA_SET"

cat "$OUT"
