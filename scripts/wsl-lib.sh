#!/usr/bin/env bash
# WSL uçtan uca testlerinin ortak parçaları (source edilir, doğrudan çalıştırılmaz).
#
# Topoloji: GM ptp4l `ns-gm` içinde (veth-gm, 10.20.0.2), istemci ptp4l kök ağ
# alanında (veth-fw, 10.20.0.1). İstemci MUTLAKA `free_running 1` ile çalışır;
# yoksa WSL sanal makinesinin saatini adımlar.
set -uo pipefail

GC_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GC_BIN="$GC_ROOT/target/debug/ghostclockd"
GC_GM_CFG=/tmp/gc-lib-gm.cfg
GC_CLI_CFG=/tmp/gc-lib-cli.cfg
GC_GM_LOG=/tmp/gc-lib-gm.log
GC_CLI_LOG=/tmp/gc-lib-cli.log
GC_CLI_UDS=/var/run/gc-cli
GC_CLI_UDS_RO=/var/run/gc-cli-ro
GC_PIDS=()
GC_FAILED=0

gc_ok() { echo "  [OK]   $*"; }
gc_fail() {
	echo "  [FAIL] $*"
	GC_FAILED=1
}

# Betiğin sonunda çağrılır: herhangi bir kontrol başarısızsa 1 ile çıkar.
gc_exit() {
	[[ "$GC_FAILED" -eq 0 ]] && echo "SONUÇ: BAŞARILI" || echo "SONUÇ: BAŞARISIZ"
	exit "$GC_FAILED"
}

gc_stop_daemons() {
	local pid
	for pid in "${GC_PIDS[@]:-}"; do
		[[ -n "$pid" ]] || continue
		sudo kill "$pid" 2>/dev/null
		wait "$pid" 2>/dev/null
	done
	GC_PIDS=()
}

gc_cleanup() {
	gc_stop_daemons
	sudo pkill -f "ptp4l -i veth-gm" 2>/dev/null
	sudo pkill -f "ptp4l -i veth-fw" 2>/dev/null
	sudo tc qdisc del dev veth-fw clsact 2>/dev/null
	sudo ip netns del ns-gm 2>/dev/null
	sudo ip link del veth-fw 2>/dev/null
}

gc_setup_links() {
	gc_cleanup
	sudo ip netns add ns-gm
	sudo ip link add veth-fw type veth peer name veth-gm netns ns-gm
	sudo ip link set veth-fw up
	sudo ip netns exec ns-gm ip link set veth-gm up
	sudo ip netns exec ns-gm ip link set lo up
	# Kaynak adresi olmayan paketler 0.0.0.0'dan çıkar ve IP yığınında düşer.
	sudo ip addr add 10.20.0.1/24 dev veth-fw
	sudo ip netns exec ns-gm ip addr add 10.20.0.2/24 dev veth-gm
}

gc_write_ptp_configs() { # <multicast|unicast>
	printf '[global]\nlogSyncInterval -3\n' >"$GC_GM_CFG"
	printf '[global]\nclientOnly 1\nfree_running 1\nlogSyncInterval -3\nuds_address %s\nuds_ro_address %s\n' \
		"$GC_CLI_UDS" "$GC_CLI_UDS_RO" >"$GC_CLI_CFG"
	[[ "$1" == unicast ]] || return 0
	echo "unicast_listen 1" >>"$GC_GM_CFG"
	# Kısa süre: ajan sonradan başlasa da yenileme pazarlığını görür.
	cat >>"$GC_CLI_CFG" <<'CFG'
unicast_req_duration 10
[unicast_master_table]
table_id 1
logQueryInterval 2
UDPv4 10.20.0.2
[veth-fw]
unicast_master_table 1
CFG
}

gc_setup_gm_client() { # <multicast|unicast>
	gc_setup_links
	gc_write_ptp_configs "$1"
	sudo ip netns exec ns-gm ptp4l -i veth-gm -S -f "$GC_GM_CFG" -m -l 6 >"$GC_GM_LOG" 2>&1 &
	local _
	for _ in $(seq 1 40); do
		grep -q "assuming the grand master role" "$GC_GM_LOG" 2>/dev/null && break
		sleep 1
	done
	sudo ptp4l -i veth-fw -S -f "$GC_CLI_CFG" -m -l 6 >"$GC_CLI_LOG" 2>&1 &
	for _ in $(seq 1 40); do
		grep -qE "to (UNCALIBRATED|SLAVE)" "$GC_CLI_LOG" 2>/dev/null && return 0
		sleep 1
	done
	gc_fail "istemci ptp4l GM'e bağlanamadı"
	tail -10 "$GC_CLI_LOG"
	return 1
}

gc_build_daemon() {
	source "$HOME/.cargo/env" 2>/dev/null || true
	(cd "$GC_ROOT" && cargo build -p ghostclock-daemon 2>&1 | tail -5)
	[[ -x "$GC_BIN" ]] || {
		gc_fail "ghostclockd derlenemedi"
		exit 1
	}
}

# <dosya> <arayüz> <prometheus-portu> <uds_ro>; ek TOML stdin'den eklenir.
gc_write_config() {
	cat >"$1" <<CFG
node_id = "wsl-test"
ptp_domains = [0]
mode = "observe"
[[interfaces]]
name = "$2"
leg = "unknown"
$(cat)
[ptp4l]
uds_ro = "$4"
poll_hz = 2.0
[export]
prometheus_listen = "127.0.0.1:$3"
CFG
}

# <metrik-adı> <metin>: ilk eşleşen serinin değeri (yoksa boş).
gc_value() {
	grep -E "^$1(\{| )" <<<"$2" | head -1 | awk '{print $NF}'
}
