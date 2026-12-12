#!/usr/bin/env bash
# Maps the composed condition family with the scanner and ingests the bodies
# through Community's AddHostWithSource handler into a disposable PostgreSQL.
# Requires SCANNER and COMMUNITY checkouts and PG_BIN (initdb, pg_ctl).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
authoring=$(cd "$here/../.." && pwd)
work=$(mktemp -d); mkdir "$work/reports"
trap '"$PG_BIN/pg_ctl" -D "$work/data" -m fast stop >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
PYTHONDONTWRITEBYTECODE=1 python3 -B "$authoring/compose.py" --spec "$authoring/examples/condition-family.spec.lua" --output "$work/condition-family.lua" >/dev/null
grep -v '^//go:build ignore' "$here/scanner_report.go" > "$work/scanner_report.go"
printf '{"Replace":{"%s/cmd/capacity/main.go":"%s/scanner_report.go"}}' "$SCANNER" "$work" > "$work/overlay.json"
(cd "$SCANNER" && go run -overlay "$work/overlay.json" ./cmd/capacity "$work/condition-family.lua" "$work/reports" 0 1 8 32 33 100 179)
"$PG_BIN/initdb" -D "$work/data" -U postgres --auth=trust >/dev/null
"$PG_BIN/pg_ctl" -D "$work/data" -l "$work/pg.log" -o "-k $work -p 56417 -c listen_addresses=''" -w start >/dev/null
r=$work/reports
(cd "$COMMUNITY/sirius-api" && DB_HOST="$work" DB_PORT=56417 DB_NAME=postgres DB_USER=postgres \
  go run -mod=readonly "$here/ingest_report.go" $r/report-001.json $r/report-008.json $r/report-032.json \
  $r/report-033.json $r/report-100.json $r/report-179.json $r/report-179.json $r/report-033.json) 2>&1 | grep -v " INFO "
