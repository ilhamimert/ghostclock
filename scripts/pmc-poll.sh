#!/usr/bin/env bash
# ptp4l yönetim datasetlerini pmc ile oku (daemon ptp4l.rs için referans/fallback).
# Kullanım: ./scripts/pmc-poll.sh [uds_ro_path]
set -euo pipefail

UDS="${1:-/var/run/ptp4lro}"
PMC=(pmc -u -b 0 -s "$UDS")

for id in \
	'GET TIME_STATUS_NP' \
	'GET CURRENT_DATA_SET' \
	'GET PARENT_DATA_SET' \
	'GET PORT_DATA_SET' \
	'GET PORT_STATS_NP' \
	'GET PORT_SERVICE_STATS_NP'
do
	echo "=== $id ==="
	"${PMC[@]}" "$id" || echo "(başarısız: $id)"
	echo
done
