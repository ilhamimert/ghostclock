#!/usr/bin/env bash
# Lab arıza enjeksiyonu (mimari §15). SADECE test ağında kullan.
# Kullanım:
#   ./scripts/inject-fault.sh jitter  eth0 20us 15us
#   ./scripts/inject-fault.sh delay   eth0 5000us
#   ./scripts/inject-fault.sh asym    eth0 3000us      # tek yön (ingress)
#   ./scripts/inject-fault.sh clear   eth0
set -euo pipefail

cmd="${1:?jitter|delay|asym|clear}"
ifc="${2:?iface}"

case "$cmd" in
	jitter)
		d="${3:?delay}"; j="${4:?jitter}"
		sudo tc qdisc replace dev "$ifc" root netem delay "$d" "$j" distribution normal
		echo "netem delay $d jitter $j -> $ifc" ;;
	delay)
		d="${3:?delay}"
		sudo tc qdisc replace dev "$ifc" root netem delay "$d"
		echo "netem delay $d -> $ifc" ;;
	asym)
		# ingress asimetri: ifb üzerinden sadece gelen yöne gecikme
		d="${3:?delay}"
		sudo modprobe ifb
		sudo ip link add ifb0 type ifb 2>/dev/null || true
		sudo ip link set ifb0 up
		sudo tc qdisc add dev "$ifc" handle ffff: ingress 2>/dev/null || true
		sudo tc filter replace dev "$ifc" parent ffff: protocol all u32 match u32 0 0 \
			action mirred egress redirect dev ifb0
		sudo tc qdisc replace dev ifb0 root netem delay "$d"
		echo "ingress-only delay $d -> $ifc (ifb0)" ;;
	clear)
		sudo tc qdisc del dev "$ifc" root 2>/dev/null || true
		sudo tc qdisc del dev "$ifc" handle ffff: ingress 2>/dev/null || true
		sudo tc qdisc del dev ifb0 root 2>/dev/null || true
		echo "temizlendi: $ifc" ;;
	*)
		echo "bilinmeyen: $cmd" >&2; exit 1 ;;
esac
