#!/usr/bin/env bash
# Gerçek ptp4l <-> pmc yönetim trafiğini yakalar (ayrıştırıcı fixture'ları için).
# Her sorgu TEK KEZ çalışır: okunur pmc çıktısı ile ham baytlar AYNI alışverişten
# gelir, böylece sayaç değerleri birbirini tutar.
# Kullanım (WSL): bash scripts/dev-capture-pmc-proto.sh
# Çıktı: /tmp/proto_dump.txt (ayrıca stdout); çözmek için dev-decode-pmc-proto.py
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

sudo ip netns exec ns-gm ptp4l -i veth-gm -S -m -l 6 >/tmp/gm.log 2>&1 &
# Yalnız GM: LISTENING -> (announce alım zaman aşımı) -> MASTER. Sonrasında
# tx Sync/Announce/Follow_Up sayaçları sıfırdan büyük olsun diye biraz bekle;
# bayt sırasını bu sayaçlar kanıtlar.
for _ in $(seq 1 40); do
	grep -q "assuming the grand master role" /tmp/gm.log 2>/dev/null && break
	sleep 1
done
sleep 6

OUT=/tmp/proto_dump.txt
: >"$OUT"

capture() {
	local name="$1" query="$2"
	{
		echo "===== $name ====="
		echo "-- pretty (ground truth) --"
	} >>"$OUT"
	sudo ip netns exec ns-gm strace -f -o /tmp/_st.txt -e trace=network -s 4000 -x \
		pmc -u -b 0 -s /var/run/ptp4l "$query" >/tmp/_pretty.txt 2>&1
	cat /tmp/_pretty.txt >>"$OUT"
	echo "-- raw --" >>"$OUT"
	grep -E "sendto\(|recvfrom\(" /tmp/_st.txt | while read -r line; do
		hexpart=$(echo "$line" | grep -oP '"\K[^"]+(?=")' | head -1)
		if echo "$line" | grep -q "sendto("; then
			echo "REQ:${hexpart}" >>"$OUT"
		else
			echo "RESP:${hexpart}" >>"$OUT"
		fi
	done
	echo >>"$OUT"
}

capture DEFAULT_DATA_SET "GET DEFAULT_DATA_SET"
capture TIME_STATUS_NP "GET TIME_STATUS_NP"
capture CURRENT_DATA_SET "GET CURRENT_DATA_SET"
capture PARENT_DATA_SET "GET PARENT_DATA_SET"
capture PORT_DATA_SET "GET PORT_DATA_SET"
capture PORT_STATS_NP "GET PORT_STATS_NP"
capture PORT_SERVICE_STATS_NP "GET PORT_SERVICE_STATS_NP"

cat "$OUT"
