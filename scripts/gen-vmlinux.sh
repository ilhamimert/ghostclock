#!/usr/bin/env bash
# CO-RE için vmlinux.h üret (hedef kernel BTF'inden).
# Kullanım: ./scripts/gen-vmlinux.sh [çıktı yolu]
set -euo pipefail

OUT="${1:-bpf/vmlinux.h}"

if ! command -v bpftool >/dev/null 2>&1; then
	echo "bpftool yok. Ubuntu: sudo apt install linux-tools-$(uname -r) linux-tools-common" >&2
	exit 1
fi

if [[ ! -e /sys/kernel/btf/vmlinux ]]; then
	echo "/sys/kernel/btf/vmlinux yok — kernel BTF ile derlenmemiş (CONFIG_DEBUG_INFO_BTF)." >&2
	exit 1
fi

mkdir -p "$(dirname "$OUT")"
bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$OUT"
echo "yazıldı: $OUT ($(wc -l < "$OUT") satır)"
