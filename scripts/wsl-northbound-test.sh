#!/usr/bin/env bash
set -uo pipefail
# Uçtan uca kuzey yönü: sahte node -> mTLS -> korelasyon -> webhook (HTTPS) + OTLP.
# Tüm alıcılar yereldir (127.0.0.1); sudo gerekmez.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
source "$HOME/.cargo/env" 2>/dev/null || true
W=$(mktemp -d)
L2_PID=""; HOOK_PID=""; OTLP_PID=""
FAILED=0
ok() { echo "  [OK] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }
check() { local text="$1"; shift; if "$@"; then ok "$text"; else fail "$text"; fi; }
cleanup() {
	local pid
	for pid in $L2_PID $HOOK_PID $OTLP_PID; do
		kill "$pid" 2>/dev/null
	done
	rm -rf "$W"
}
trap cleanup EXIT

BIN=./target/debug/ghostclock-correlator
if ! cargo build -p ghostclock-correlator >"$W/build.log" 2>&1; then
	tail -30 "$W/build.log"; fail "derleme"; exit 1
fi
bash scripts/gen-certs.sh "$W/tls" correlator l2-node localhost >/dev/null || { fail "sertifika"; exit 1; }
printf 'test-hmac-anahtari\n' > "$W/hmac"
printf 'Bearer yerel-test\n' > "$W/auth"

# start_capture <hook|otlp> <port> [ek argümanlar]
start_capture() {
	local name="$1" port="$2"; shift 2
	python3 scripts/dev-http-capture.py --port "$port" --out "$W/$name" "$@" >"$W/$name.log" 2>&1 &
}

# write_config <dosya> <denetim kaydı> <include_suppressed> [ek toml]
write_config() {
	cat > "$1" <<CFG
listen = "127.0.0.1:9990"
prometheus_listen = "127.0.0.1:9981"
audit_log = "$2"
[tls]
ca = "$W/tls/ca.pem"
cert = "$W/tls/correlator.pem"
key = "$W/tls/correlator.key"
[[topology.switches]]
id = "leaf-a1"
[[topology.nodes]]
id = "l2-node"
leg_a = "leaf-a1"
[[notify.webhooks]]
name = "noc"
url = "https://localhost:9993/hook"
ca = "$W/tls/ca.pem"
hmac_secret_file = "$W/hmac"
authorization_file = "$W/auth"
include_suppressed = $3
[otlp]
endpoint = "http://127.0.0.1:9994"
${4:-}
CFG
}

start_correlator() {
	"$BIN" --config "$1" > "$2" 2>&1 &
	L2_PID=$!
	sleep 1
}

stop_correlator() {
	kill -TERM "$L2_PID" 2>/dev/null
	wait "$L2_PID"
	local status=$?
	L2_PID=""
	return $status
}

fake_node() {
	python3 scripts/dev-fake-node.py --port 9990 --tls "$W/tls" --node l2-node "$@" \
		|| fail "sahte node"
}

metric() { curl -s http://127.0.0.1:9981/metrics | grep -E "^$1" ; }

# verify <dizin> <ifade>: kabul edilen (204) istekler `ok`, tümü `all` listesinde.
verify() {
	python3 - "$1" "$W/hmac" "$2" <<'PY'
import glob, hashlib, hmac, json, sys
directory, secret_file, expression = sys.argv[1:4]
secret = open(secret_file, "rb").read().rstrip(b"\n")
every = [json.load(open(p, encoding="utf-8")) for p in sorted(glob.glob(directory + "/req-*.json"))]
accepted = [r for r in every if r["status"] == 204]

def signed(r):
    msg = r["headers"]["x-ghostclock-timestamp"].encode() + b"." + r["body"].encode()
    want = "sha256=" + hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, r["headers"].get("x-ghostclock-signature", ""))

def bodies(kind):
    return [b for b in (json.loads(r["body"]) for r in accepted) if b.get("change") == kind]

def records():
    return [rec for r in accepted
            for res in json.loads(r["body"]).get("resourceLogs", [])
            for scope in res["scopeLogs"] for rec in scope["logRecords"]]

sys.exit(0 if eval(expression) else 1)
PY
}

start_capture hook 9993 --cert "$W/tls/localhost.pem" --key "$W/tls/localhost.key"
HOOK_PID=$!
start_capture otlp 9994
OTLP_PID=$!
sleep 1

echo "== 1. aşama: olay aç / kapat"
write_config "$W/l2.toml" "$W/audit.jsonl" false
check "--check gizli dosyalarla geçer" bash -c "$BIN --config $W/l2.toml --check >/dev/null 2>&1"
start_correlator "$W/l2.toml" "$W/l2.log"
fake_node Degraded:5 Healthy:5
sleep 3
check "webhook incident.opened aldı" verify "$W/hook" 'len(bodies("opened")) == 1'
check "webhook incident.resolved aldı" verify "$W/hook" 'len(bodies("resolved")) == 1'
check "503 sonrası yeniden denendi" verify "$W/hook" 'every[0]["status"] == 503 and every[1]["body"] == every[0]["body"]'
check "HMAC imzası Python ile doğrulandı" verify "$W/hook" 'bool(every) and all(signed(r) for r in every)'
check "başlıklar (event, authorization)" verify "$W/hook" \
	'accepted[0]["headers"]["x-ghostclock-event"] == "incident.opened" and accepted[0]["headers"]["authorization"] == "Bearer yerel-test"'
check "OTLP resourceLogs, /v1/logs" verify "$W/otlp" \
	'bool(records()) and all(r["path"] == "/v1/logs" for r in every) and records()[0]["severityText"] == "WARN"'
check "notify_sent sayacı" bash -c 'curl -s http://127.0.0.1:9981/metrics | grep -qE "^ghostclock_notify_sent_total\{webhook=\"noc\"\} 2"'
check "notify_failures sıfır" bash -c 'curl -s http://127.0.0.1:9981/metrics | grep -qE "^ghostclock_notify_failures_total\{webhook=\"noc\"\} 0"'
check "OTLP sayacı" bash -c 'curl -s http://127.0.0.1:9981/metrics | grep -qE "^ghostclock_otlp_sent_records_total [1-9]"'
check "SIGTERM ile temiz çıkış" stop_correlator
check "kapanış günlüğü" grep -q "kapanıyor" "$W/l2.log"
check "denetim kaydı zinciri" "$BIN" --verify-audit "$W/audit.jsonl"

echo "== 2. aşama: bakım penceresi şu anı kapsıyor"
rm -rf "$W/hook"/req-* "$W/otlp"/req-*
FROM=$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)
TO=$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)
write_config "$W/l2m.toml" "$W/audit2.jsonl" true "[[maintenance]]
name = \"wsl-bakim\"
scope = [\"leaf-a1\"]
from = \"$FROM\"
to = \"$TO\""
start_correlator "$W/l2m.toml" "$W/l2m.log"
fake_node Degraded:4
sleep 2
check "opened: suppressed + maintenance" verify "$W/hook" \
	'[(b["incident"]["suppressed"], b["incident"].get("maintenance")) for b in bodies("opened")] == [(True, "wsl-bakim")]'
check "bastırılmış olay OTLP'de INFO" verify "$W/otlp" 'bool(records()) and records()[0]["severityText"] == "INFO"'
check "incidents_suppressed=1" bash -c 'curl -s http://127.0.0.1:9981/metrics | grep -qE "^ghostclock_incidents_suppressed 1"'
check "incidents_open=0" bash -c 'curl -s http://127.0.0.1:9981/metrics | grep -qE "^ghostclock_incidents_open 0"'
check "SIGTERM ile temiz çıkış" stop_correlator

if [[ $FAILED -ne 0 ]]; then
	echo "-- günlükler"; tail -20 "$W"/*.log
	exit 1
fi
echo "kuzey yönü testi: tümü geçti"
