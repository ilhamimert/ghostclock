#!/usr/bin/env bash
# GhostClock — unicast PTP uçtan uca doğrulama (gerçek ptp4l pazarlığı).
#
# 1. eBPF Signaling ayrıştırması: istemci tarafındaki ajan GRANT'leri, GM
#    tarafındaki (ns-gm içindeki) ikinci ajan REQUEST'leri sayar. TC ingress
#    yalnız gelen paketi gördüğü için iki uç gerekir.
# 2. Çalmama kontrolü: ajanlar çalışırken istemci ptp4l'in rx Sync ve
#    Delay_Resp sayaçları artmaya devam etmeli. Tier 1 soketi unicast 319
#    paketlerini kendine çekerse bu sayaçlar durur.
set -uo pipefail
source "$(dirname "$0")/wsl-lib.sh"
trap gc_cleanup EXIT

client_stat() { # <sayaç-adı>
	sudo pmc -u -b 0 -s "$GC_CLI_UDS" 'GET PORT_STATS_NP' 2>/dev/null |
		awk -v k="$1" '$1 == k {print $2; exit}'
}

gc_build_daemon
gc_setup_gm_client unicast || gc_exit

gc_write_config /tmp/gc-uc-fw.toml veth-fw 9981 "$GC_CLI_UDS_RO" </dev/null
gc_write_config /tmp/gc-uc-gmside.toml veth-gm 9981 /tmp/nonexistent-ptp4lro </dev/null
sudo env RUST_LOG=debug "$GC_BIN" --config /tmp/gc-uc-fw.toml >/tmp/gc-uc-fw.log 2>&1 &
GC_PIDS+=($!)
sudo ip netns exec ns-gm "$GC_BIN" --config /tmp/gc-uc-gmside.toml >/tmp/gc-uc-gmside.log 2>&1 &
GC_PIDS+=($!)
sleep 25

echo "== çalmama kontrolü (10 sn) =="
SYNC1=$(client_stat rx_Sync)
RESP1=$(client_stat rx_Delay_Resp)
sleep 10
SYNC2=$(client_stat rx_Sync)
RESP2=$(client_stat rx_Delay_Resp)
echo "rx_Sync: $SYNC1 -> $SYNC2 ; rx_Delay_Resp: $RESP1 -> $RESP2"
((${SYNC2:-0} - ${SYNC1:-0} > 40)) && gc_ok "istemci Sync almaya devam ediyor" ||
	gc_fail "istemcinin Sync sayacı durdu: paketler çalınıyor olabilir"
((${RESP2:-0} - ${RESP1:-0} > 2)) && gc_ok "istemci Delay_Resp almaya devam ediyor" ||
	gc_fail "istemcinin Delay_Resp sayacı durdu: Delay_Req çalınıyor olabilir"

FW=$(curl -s --max-time 2 http://127.0.0.1:9981/metrics)
GM=$(sudo ip netns exec ns-gm curl -s --max-time 2 http://127.0.0.1:9981/metrics)
echo "== unicast sayaçları (istemci tarafı ajan) =="
grep '^ghostclock_ptp_unicast' <<<"$FW"
echo "== unicast sayaçları (GM tarafı ajan) =="
grep '^ghostclock_ptp_unicast' <<<"$GM"
GRANTS=$(gc_value ghostclock_ptp_unicast_grants_total "$FW")
REQUESTS=$(gc_value ghostclock_ptp_unicast_requests_total "$GM")
((${GRANTS:-0} > 0)) && gc_ok "GRANT ayrıştırıldı ($GRANTS)" || gc_fail "GRANT sayılmadı"
((${REQUESTS:-0} > 0)) && gc_ok "REQUEST ayrıştırıldı ($REQUESTS)" || gc_fail "REQUEST sayılmadı"
echo "== ajan uyarıları =="
grep -E "WARN|ERROR" /tmp/gc-uc-fw.log | head -5
gc_exit
