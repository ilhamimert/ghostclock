#!/usr/bin/env bash
# GhostClock — WSL2 (veya herhangi bir Linux) hızlı yeterlilik + derleme kontrolü.
# Gerçek NIC/HW-timestamp/GM olmadan mümkün olan en ileri doğrulama: eBPF gerçekten
# derlenir + yüklenir, ptp4l gerçekten çalışır (software timestamping). Ne YAPMAZ:
# ns-hassasiyetinde offset doğrulaması (mimari §14, ground truth gerektirir).
#
# Kullanım (WSL2 içinde):  bash scripts/wsl-quickcheck.sh
set -uo pipefail

ok()   { echo "  [OK]   $*"; }
warn() { echo "  [WARN] $*"; }
fail() { echo "  [FAIL] $*"; }

echo "== 1. Kernel / BTF =="
uname -r
if [[ -r /sys/kernel/btf/vmlinux ]]; then ok "/sys/kernel/btf/vmlinux var"; else fail "BTF yok — CONFIG_DEBUG_INFO_BTF derlenmemiş"; fi

echo "== 2. Araçlar =="
for t in clang tc ptp4l pmc phc2sys; do
	command -v "$t" >/dev/null 2>&1 && ok "$t: $(command -v "$t")" || warn "$t yok (apt install)"
done

echo "== 3. bpftool (kernel-versiyon dispatcher'ı WSL'de kırık olabilir) =="
BPFTOOL=""
if command -v bpftool >/dev/null 2>&1 && bpftool version >/dev/null 2>&1; then
	BPFTOOL=$(command -v bpftool)
else
	BPFTOOL=$(find /usr/lib -maxdepth 2 -name bpftool -type f 2>/dev/null | head -1)
fi
if [[ -n "$BPFTOOL" ]]; then ok "bpftool: $BPFTOOL"; else fail "bpftool bulunamadı"; fi

echo "== 4. vmlinux.h üret =="
OUT="$(dirname "$0")/../bpf/vmlinux.h"
if [[ -n "$BPFTOOL" ]]; then
	if "$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > "$OUT" 2>/tmp/gc-btf.err; then
		ok "yazıldı: $OUT ($(wc -l < "$OUT") satır)"
	else
		fail "btf dump başarısız: $(cat /tmp/gc-btf.err)"
	fi
fi

echo "== 5. eBPF gerçek derleme (clang -target bpf) =="
BPFC="$(dirname "$0")/../bpf/ptp_probe.bpf.c"
if command -v clang >/dev/null 2>&1 && [[ -s "$OUT" ]]; then
	if clang -O2 -g -target bpf -D__bpf__ -I"$(dirname "$OUT")" -c "$BPFC" -o /tmp/ptp_probe.o 2>/tmp/gc-clang.err; then
		ok "derlendi: /tmp/ptp_probe.o ($(stat -c%s /tmp/ptp_probe.o) bayt)"
	else
		fail "clang derleme hatası:"; sed 's/^/         /' /tmp/gc-clang.err
	fi
else
	warn "clang veya vmlinux.h yok, atlandı"
fi

echo "== 6. eBPF gerçekten yüklenebiliyor mu (sudo, TC clsact) =="
if [[ -s /tmp/ptp_probe.o ]] && command -v tc >/dev/null 2>&1; then
	IFACE=$(ip -o link show up | awk -F': ' '$2!="lo"{print $2; exit}')
	if [[ -n "$IFACE" ]]; then
		sudo tc qdisc add dev "$IFACE" clsact 2>/tmp/gc-tc.err
		if sudo tc filter add dev "$IFACE" ingress bpf da obj /tmp/ptp_probe.o sec tc 2>>/tmp/gc-tc.err; then
			ok "eBPF $IFACE üzerine YÜKLENDİ (gerçek kernel doğrulaması geçti)"
			sudo tc filter show dev "$IFACE" ingress
			sudo tc filter del dev "$IFACE" ingress 2>/dev/null
		else
			fail "tc filter attach başarısız:"; sed 's/^/         /' /tmp/gc-tc.err
		fi
		sudo tc qdisc del dev "$IFACE" clsact 2>/dev/null
	else
		warn "uygun arayüz bulunamadı"
	fi
else
	warn "önceki adım başarısızdı, atlandı"
fi

echo "== 7. NIC HW timestamp durumu (beklenen: yok, sanal NIC) =="
IFACE=$(ip -o link show up | awk -F': ' '$2!="lo"{print $2; exit}')
[[ -n "$IFACE" ]] && ethtool -T "$IFACE" 2>&1 | sed 's/^/  /' || warn "ethtool yok"

echo
echo "== Özet =="
echo "Bu ortamda mümkün: eBPF gerçek derleme + gerçek kernel yükleme, ptp4l protokol"
echo "testi (software timestamping), tc netem arıza enjeksiyonu, Rust daemon uçtan"
echo "uca akış testi."
echo "Bu ortamda MÜMKÜN DEĞİL: ns-hassasiyetinde offset/asimetri doğrulaması —"
echo "bunun için gerçek PHC'li NIC (E810/ConnectX) + PTP-aware switch gerekir"
echo "(mimari ghostclock-mimari-v2.md §14 lab testbed)."
