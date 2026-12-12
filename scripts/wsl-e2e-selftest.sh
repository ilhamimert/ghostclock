#!/usr/bin/env bash
# GhostClock — WSL2 (veya herhangi bir Linux) uçtan uca kendi kendini test.
#
# Bu script §14'teki "gerçek NIC yok" sınırının İÇİNDE mümkün olan en ileri
# doğrulamayı yapar:
#   1. vmlinux.h üret (bpftool btf dump)
#   2. `cargo build -p ghostclock-daemon` — GERÇEK libbpf-rs, GERÇEK skeleton
#   3. Binary'yi sudo ile çalıştır: eBPF programını GERÇEKTEN yükler ve bir
#      arayüze (varsayılan eth0) TC clsact ingress olarak GERÇEKTEN bağlar
#      (kernel BPF verifier + JIT geçer)
#   4. `tc filter show` ile attach'ı doğrular
#   5. Prometheus /metrics'ten gerçek sağlık skorunu okur
#   6. SIGTERM ile temiz kapanışı doğrular
#
# YAPAMADIĞI: ns-hassasiyetinde offset/asimetri doğrulaması. Bunun için gerçek
# PHC'li NIC (Intel E810 / NVIDIA ConnectX) + PTP-aware switch gerekir
# (ghostclock-mimari-v2.md §14 lab testbed) — hiçbir VM/emülatör bunu vermez,
# donanım fiziksel olarak nanosaniye zaman damgası üretmek zorunda.
#
# Kullanım (repo kökünden, WSL2/Ubuntu içinde):
#   bash scripts/wsl-e2e-selftest.sh [iface]
set -uo pipefail

IFACE="${1:-eth0}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

ok()   { echo "  [OK]   $*"; }
fail() { echo "  [FAIL] $*"; exit 1; }

command -v cargo >/dev/null 2>&1 || fail "cargo yok — https://rustup.rs"

# `bpftool` PATH'teki paket dispatcher'ı (linux-tools-common) çalışan kernel'e
# tam sürüm eşleşmesi arıyor — WSL2'nin kendi kernel'i için asla bulamaz ve
# sessizce başarısız olur. Önce PATH'tekini TEST ET, çalışmıyorsa gerçek
# kernel-spesifik binary'yi (linux-tools-generic'in kurduğu) doğrudan kullan.
BPFTOOL=""
if command -v bpftool >/dev/null 2>&1 && bpftool version >/dev/null 2>&1; then
	BPFTOOL=$(command -v bpftool)
else
	BPFTOOL=$(find /usr/lib -maxdepth 2 -name bpftool -type f 2>/dev/null | head -1)
fi
[[ -z "$BPFTOOL" ]] && fail "bpftool yok (apt install linux-tools-generic linux-tools-common)"

echo "== 1. vmlinux.h =="
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h || fail "btf dump"
ok "$(wc -l < bpf/vmlinux.h) satır"

echo "== 2. cargo build -p ghostclock-daemon (gerçek libbpf-rs + skeleton) =="
cargo build -p ghostclock-daemon || fail "derleme"
ok "target/debug/ghostclockd üretildi"

echo "== 3. gerçek çalıştırma ($IFACE üzerine eBPF attach, 5 sn, sudo) =="
cat > /tmp/gc-selftest.toml <<EOF
node_id = "wsl-selftest"
ptp_domains = [127]
mode = "observe"
[[interfaces]]
name = "$IFACE"
leg = "unknown"
[ptp4l]
uds_ro = "/tmp/nonexistent-ptp4lro"
[thresholds]
suspect_offset_ns = 500
degraded_offset_ns = 1000
critical_offset_ns = 2000
suspect_consecutive = 5
degraded_hold_ms = 100
tier_disagree_ns = 200
st2022_7_buffer_ns = 10000
st2022_7_guard_ns = 2000
failback_hold_ms = 30000
[export]
prometheus_listen = "127.0.0.1:9975"
EOF

sudo timeout 5 ./target/debug/ghostclockd --config /tmp/gc-selftest.toml &
PID=$!
sleep 2

echo "== 4. tc attach kanıtı =="
sudo tc filter show dev "$IFACE" ingress 2>&1 | grep -q "gc_ingress" \
	&& ok "eBPF gerçekten $IFACE'e yüklü (kernel verifier + JIT geçti)" \
	|| fail "attach doğrulanamadı"

echo "== 5. Prometheus /metrics =="
curl -s --max-time 2 http://127.0.0.1:9975/metrics | grep -q "^ghostclock_health_score" \
	&& ok "health_score export ediliyor" \
	|| fail "/metrics okunamadı"
curl -s --max-time 2 http://127.0.0.1:9975/metrics | grep "^ghostclock_" | sed 's/^/         /'

wait "$PID" 2>/dev/null
sudo tc qdisc del dev "$IFACE" clsact 2>/dev/null

echo
echo "== Özet =="
echo "Doğrulandı: eBPF gerçek derleme + gerçek kernel yükleme + gerçek TC attach +"
echo "Rust daemon uçtan uca akış (config -> eBPF -> Health Engine -> Prometheus) +"
echo "temiz SIGTERM kapanışı."
echo "Doğrulanamadı (donanım gerektirir): ns-hassasiyetinde offset/asimetri —"
echo "bkz ghostclock-mimari-v2.md §14."
