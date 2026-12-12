#!/usr/bin/env bash
# GhostClock — ham örnek kaydı ve yeniden kalibrasyon uçtan uca (gerçek ptp4l
# Tier 0 verisiyle): JSONL, öneri dosyası, histogram kalıcılığı, eşik bandı.
# Yaklaşık 90 sn sürer.
set -uo pipefail
source "$(dirname "$0")/wsl-lib.sh"
trap gc_cleanup EXIT
WORK=/tmp/gc-recal
PORT=9983

start_agent() {
	sudo "$GC_BIN" --config /tmp/gc-recal.toml >>/tmp/gc-recal.log 2>&1 &
	GC_PIDS+=($!)
}
metrics() { curl -s --max-time 2 "http://127.0.0.1:$PORT/metrics"; }

degraded_in_band() {
	local v
	v=$(metrics | grep '^ghostclock_threshold_ns' | grep 'kind="degraded"' | awk '{print $NF}')
	echo "degraded eşiği: ${v:-yok} ns (yapılandırılan 1000)"
	awk -v v="${v:-0}" 'BEGIN { exit !(v >= 1000 && v <= 2000) }' &&
		gc_ok "eşik [1000, 2000] bandında" || gc_fail "eşik bant dışında"
}

gc_build_daemon
sudo rm -rf "$WORK"
: >/tmp/gc-recal.log
gc_setup_gm_client multicast || gc_exit
gc_write_config /tmp/gc-recal.toml veth-fw "$PORT" "$GC_CLI_UDS_RO" <<CFG
[storage]
enabled = true
dir = "$WORK/samples"
[recalibration]
enabled = true
interval_secs = 60
min_samples = 30
apply = true
state_dir = "$WORK/state"
CFG
start_agent
sleep 75

sudo cat "$WORK"/samples/samples-*.jsonl >/tmp/gc-recal-samples.jsonl
python3 - /tmp/gc-recal-samples.jsonl <<'PY' && gc_ok "JSONL satırları ayrışıyor (kind=ptp var)" || gc_fail "JSONL bozuk veya boş"
import collections, json, sys
kinds = collections.Counter(json.loads(line)["kind"] for line in open(sys.argv[1]))
print("örnekler:", dict(kinds))
sys.exit(0 if kinds["ptp"] > 0 else 1)
PY
echo "== öneri dosyası =="
sudo cat "$WORK/state/recalibration-proposal.toml"
sudo grep -q '^bounded_degraded_offset_ns' "$WORK/state/recalibration-proposal.toml" &&
	gc_ok "öneri hesaplandı" || gc_fail "öneri hesaplanmadı"
sudo test -s "$WORK/state/rolling-veth-fw.json" && gc_ok "rolling-veth-fw.json var" ||
	gc_fail "rolling durumu yok"
degraded_in_band
BEFORE=$(gc_value ghostclock_recalibration_samples "$(metrics)")

echo "== yeniden başlatma =="
gc_stop_daemons
start_agent
sleep 4
AFTER=$(gc_value ghostclock_recalibration_samples "$(metrics)")
echo "örnek sayısı: ${BEFORE:-yok} -> ${AFTER:-yok}"
((${BEFORE:-0} > 0 && ${AFTER:-0} >= ${BEFORE:-0})) && gc_ok "histogram kaldığı yerden sürüyor" ||
	gc_fail "histogram yeniden başlatmada kayboldu"
degraded_in_band
echo "== ajan uyarıları =="
grep -E "WARN|ERROR" /tmp/gc-recal.log | head -5
gc_exit
