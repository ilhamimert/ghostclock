#!/usr/bin/env bash
# Windows çalışma ağacını WSL ev dizinindeki özel bir kopyaya eşitler ve komutu
# GLOBAL kilit altında orada çalıştırır. Neden: /mnt/... yavaş; WSL testleri sabit
# netns/veth adları, portlar ve /tmp dosyaları kullanır — eşzamanlı iki test çakışır.
# Kullanım: bash scripts/wsl-sync-run.sh <kopya-adı> <komut> [argümanlar...]
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
NAME="${1:?kopya adı gerekli (ör. gc-wp1)}"
shift
[[ $# -gt 0 ]] || { echo "komut gerekli" >&2; exit 2; }
DST="$HOME/$NAME"
mkdir -p "$DST"
rsync -a --delete --exclude '/target/' --exclude '/.git/' --exclude '/bpf/vmlinux.h' "$SRC/" "$DST/"
cd "$DST"
source "$HOME/.cargo/env" 2>/dev/null || true
if [[ ! -s bpf/vmlinux.h ]]; then
	BPFTOOL=$(command -v bpftool || true)
	if [[ -z "$BPFTOOL" ]] || ! "$BPFTOOL" version >/dev/null 2>&1; then
		BPFTOOL=$(find /usr/lib /usr/sbin -maxdepth 3 -name bpftool -type f 2>/dev/null | head -1)
	fi
	"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
fi
exec flock -w 3600 /tmp/ghostclock-wsl.lock "$@"
