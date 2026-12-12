#!/usr/bin/env bash
# mTLS için CA + uç sertifikaları üretir. İsim = sertifika SAN = node_id.
# Kullanım: scripts/gen-certs.sh <dizin> correlator studio-a-rx-01 ...
set -euo pipefail
DIR="$1"; shift
mkdir -p "$DIR"; cd "$DIR"; umask 077
if [[ ! -f ca.pem ]]; then
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
		-keyout ca.key -out ca.pem -days 825 -subj "/CN=GhostClock CA" \
		-addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
fi
for name in "$@"; do
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
		-keyout "$name.key" -out "$name.csr" -subj "/CN=$name" 2>/dev/null
	openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
		-out "$name.pem" -days 397 -extfile <(printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n' "$name") 2>/dev/null
	rm "$name.csr"
	echo "üretildi: $DIR/$name.pem"
done
