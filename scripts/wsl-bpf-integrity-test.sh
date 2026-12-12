#!/usr/bin/env bash
# GhostClock — eBPF bütünlüğü: --bpf-hash, config sabitlemesi (bpf_sha256) ve
# yüklenen programın etiketinin `bpftool prog show` ile karşılaştırılması.
set -uo pipefail
source "$(dirname "$0")/wsl-lib.sh"
trap gc_cleanup EXIT
PORT=9984
CFG=/tmp/gc-bpf.toml

write_pinned() { # <özet>
	gc_write_config "$CFG" veth-fw "$PORT" /tmp/nonexistent-ptp4lro </dev/null
	sed -i "1i bpf_sha256 = \"$1\"" "$CFG"
}

gc_build_daemon
gc_setup_links
BPFTOOL=$(command -v bpftool || true)
if [[ -z "$BPFTOOL" ]] || ! "$BPFTOOL" version >/dev/null 2>&1; then
	BPFTOOL=$(find /usr/lib /usr/sbin -maxdepth 3 -name bpftool -type f 2>/dev/null | head -1)
fi

HASH=$("$GC_BIN" --bpf-hash)
OBJ=$(ls -t "$GC_ROOT"/target/debug/build/ghostclock-daemon-*/out/ptp_probe.bpf.o | head -1)
SUM=$(sha256sum "$OBJ" | awk '{print $1}')
echo "--bpf-hash : $HASH"
echo "sha256sum  : $SUM"
[[ -n "$HASH" && "$HASH" == "$SUM" ]] && gc_ok "özet nesne dosyasıyla aynı" || gc_fail "özet uyuşmuyor"

write_pinned "$(printf '0%.0s' {1..64})"
OUT=$(sudo timeout 10 "$GC_BIN" --config "$CFG" 2>&1)
RC=$?
echo "$OUT" | tail -3
((RC != 0 && RC != 124)) && grep -q "özeti uyuşmuyor" <<<"$OUT" && grep -q "$HASH" <<<"$OUT" &&
	gc_ok "yanlış sabitleme reddedildi (rc=$RC)" || gc_fail "yanlış sabitleme reddedilmedi (rc=$RC)"
sudo tc filter show dev veth-fw ingress 2>/dev/null | grep -q gc_ingress &&
	gc_fail "reddedilen ajan yine de programı bağlamış" || gc_ok "hiçbir program bağlanmadı"

write_pinned "$HASH"
sudo "$GC_BIN" --config "$CFG" >/tmp/gc-bpf.log 2>&1 &
GC_PIDS+=($!)
sleep 4
INFO=$(curl -s --max-time 2 "http://127.0.0.1:$PORT/metrics" | grep '^ghostclock_bpf_info')
echo "$INFO"
ID=$(grep -oP 'prog_id="\K[0-9]+' <<<"$INFO")
TAG=$(grep -oP 'prog_tag="\K[0-9a-f]{16}' <<<"$INFO")
KERNEL=$(sudo "$BPFTOOL" prog show id "${ID:-0}" 2>&1)
echo "$KERNEL" | head -2
[[ -n "$TAG" ]] && grep -q "tag $TAG" <<<"$KERNEL" && gc_ok "prog_tag bpftool ile aynı" ||
	gc_fail "prog_tag uyuşmuyor veya ajan başlamadı"
gc_exit
