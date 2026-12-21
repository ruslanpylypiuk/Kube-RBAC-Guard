#!/usr/bin/env bash
# Webhook collectors of one cluster share a Postgres database, and report
# reads it as it reads SQLite. Run it on the Postgres of hack/pg.sh:
#
#   make build && hack/pg.sh hack/e2e-pg.sh
#
# 1. The fixture's events, split by audit ID into two EventList files, go
#    one file to each of two collectors on one database. The report equals
#    that of one SQLite collector that got both files.
# 2. One collector is killed with -9 between two posts and started again.
#    The report equals an uninterrupted SQLite run's.
# 3. Ten rounds: the role's password rotates in the role and in
#    --db-password-file, pg_terminate_backend ends the collector's idle
#    connection, and a batch posted 1s later answers 200. Then the
#    connection ends during a flush that waits for a row lock, and the post
#    still answers 200: the flush ran again on a new connection. The
#    collector is the process that started, and the report equals an
#    uninterrupted SQLite run's.
#
# The collectors read the password from the file only. BIN=<binary> runs
# another build.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
FIXTURE=$ROOT/internal/audit/testdata/kind-events.jsonl
SNAPSHOT=$ROOT/internal/report/testdata/snapshot.yaml
PSQL=${KRG_PSQL:?run me under hack/pg.sh}
WORK=$(mktemp -d)
HOSTPORT=${KRG_TEST_POSTGRES#*@}
HOSTPORT=${HOSTPORT%%/*}
DB="postgres://krg_e2e@$HOSTPORT/krg_e2e?sslmode=disable"
PIDS=()

cleanup() {
	status=$?
	for pid in "${PIDS[@]}"; do
		kill -TERM "$pid" 2>/dev/null || true
	done
	wait 2>/dev/null || true
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-pg: FAIL, artifacts and logs kept in $WORK" >&2
	fi
}
trap cleanup EXIT

fail() {
	echo "e2e-pg: $*" >&2
	exit 1
}

[[ -x $BIN ]] || fail "$BIN missing, run make build"

password() { head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9'; }

# rotate sets a new password in the role, then in the file.
rotate() {
	local pw
	pw=$(password)
	"$PSQL" -v pw="$pw" <<<"ALTER ROLE krg_e2e PASSWORD :'pw'"
	printf '%s\n' "$pw" >"$WORK/pw.new"
	mv "$WORK/pw.new" "$WORK/pw"
}

# batch <name> <all|even|odd> writes $WORK/<name>.json: an EventList of the
# fixture's events whose audit ID is in the half, under audit IDs suffixed
# with <name>, moved in time so the last ends now.
batch() {
	jq -s --arg name "$1" --arg half "$2" --argjson now "$(date +%s)" '
		def secs: sub("\\.[0-9]+Z$"; "Z") | fromdate;
		(map(.stageTimestamp | secs) | max) as $end |
		def shift: ((secs + $now - $end) | todate | sub("Z$"; "")) + (capture("(?<f>\\.[0-9]+Z)$").f);
		([.[].auditID] | unique) as $ids |
		{kind: "EventList", apiVersion: "audit.k8s.io/v1", items: [.[]
			| select(.auditID as $id | $half == "all" or ($ids | index($id)) % 2 == (if $half == "even" then 0 else 1 end))
			| .auditID += "-" + $name
			| .requestReceivedTimestamp |= shift
			| .stageTimestamp |= shift]}' "$FIXTURE" >"$WORK/$1.json"
}

# start <name> <db> [flags] starts a webhook collector, logging to a file of
# its own, and sets pid and port.
STARTS=0
start() {
	local log
	STARTS=$((STARTS + 1))
	log=$WORK/$STARTS-$1.log
	port=""
	env -u PGPASSWORD "$BIN" collect --mode webhook --insecure-http --listen 127.0.0.1:0 --no-snapshot --cluster-uid e2e \
		--metrics-listen "" --db "$2" "${@:3}" >"$log" 2>&1 &
	pid=$!
	for _ in $(seq 1 100); do
		port=$(sed -n 's|.*receiving audit webhook batches on http://127.0.0.1:\([0-9]*\).*|\1|p' "$log" | tail -1)
		[[ -n $port ]] && kill -0 "$pid" 2>/dev/null && break
		port=""
		sleep 0.1
	done
	[[ -n $port ]] || { cat "$log" >&2; fail "collector $1 did not start"; }
	PIDS+=("$pid")
}

stop() { # pid
	kill -TERM "$1" 2>/dev/null || true
	wait "$1" 2>/dev/null || true
}

# post <port> <batch> fails unless the collector answers 200.
post() {
	local code
	code=$(curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data-binary "@$WORK/$2.json" "http://127.0.0.1:$1/")
	[[ $code == 200 ]] || fail "batch $2 answered $code"
}

report() { # db out [flags]
	"$BIN" report --db "$1" --snapshot-file "$SNAPSHOT" --format json "${@:3}" >"$2"
}

# reference <name> <batch>... posts the batches to one collector on a new
# SQLite database, without a stop, and writes its report.
reference() {
	start "ref-$1" "$WORK/ref-$1.db"
	for b in "${@:2}"; do
		post "$port" "$b"
	done
	stop "$pid"
	report "$WORK/ref-$1.db" "$WORK/ref-$1.json"
}

# same <name> compares the Postgres report with the reference's.
same() {
	report "$DB" "$WORK/pg-$1.json" --db-password-file "$WORK/pw"
	"$ROOT/hack/lib/report-eq.sh" "$WORK/pg-$1.json" "$WORK/ref-$1.json" || fail "the Postgres report differs from SQLite's"
	jq -r '"  equal: \(.window.eventsSeen) events seen, \(.window.eventsCounted) counted, \(.window.gaps | length) gaps"' "$WORK/pg-$1.json"
}

echo "== Postgres $HOSTPORT, role and database krg_e2e"
pw=$(password)
printf '%s\n' "$pw" >"$WORK/pw"
"$PSQL" -v pw="$pw" <<<"SET client_min_messages = warning; DROP DATABASE IF EXISTS krg_e2e WITH (FORCE); DROP ROLE IF EXISTS krg_e2e;
CREATE ROLE krg_e2e LOGIN PASSWORD :'pw'; CREATE DATABASE krg_e2e OWNER krg_e2e;"

echo "== 1. two collectors, one file each, one database"
batch a even
batch b odd
start pg-1 "$DB" --db-password-file "$WORK/pw"
p1=$pid port1=$port
start pg-2 "$DB" --db-password-file "$WORK/pw"
p2=$pid port2=$port
post "$port1" a
post "$port2" b
stop "$p1"
stop "$p2"
reference 1 a b
same 1

echo "== 2. kill -9 between two posts"
start pg-1 "$DB" --db-password-file "$WORK/pw"
p1=$pid port1=$port
batch c all
post "$port1" c
kill -9 "$p1"
wait "$p1" 2>/dev/null || true
start pg-1 "$DB" --db-password-file "$WORK/pw"
p1=$pid port1=$port
batch d all
post "$port1" d
stop "$p1"
reference 2 a b c d
same 2

echo "== 3. ten password rotations, each with an idle and a busy connection ended"
start pg-1 "$DB" --db-password-file "$WORK/pw"
p1=$pid port1=$port
batches=(a b c d)
for i in $(seq 1 10); do
	rotate
	ended=$("$PSQL" -tA <<<"SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'krg_e2e'")
	[[ $ended -ge 1 ]] || fail "round $i: the collector had no connection to end"
	sleep 1
	batch "idle-$i" all
	post "$port1" "idle-$i"
	batches+=("idle-$i")

	# A transaction of the test holds the cluster's windows row, so the
	# flush of the next batch waits for it, and its connection ends then.
	"$PSQL" -d krg_e2e <<<"BEGIN; SELECT 1 FROM windows WHERE cluster = 'default' FOR UPDATE; SELECT pg_sleep(2); COMMIT;" >/dev/null &
	holder=$!
	until [[ $("$PSQL" -tA <<<"SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep'") == 1 ]]; do
		sleep 0.05
	done
	batch "busy-$i" all
	post "$port1" "busy-$i" &
	poster=$!
	busy=""
	for _ in $(seq 1 40); do
		busy=$("$PSQL" -tA <<<"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'krg_e2e' AND wait_event_type = 'Lock'")
		[[ -n $busy ]] && break
		sleep 0.05
	done
	[[ $busy == t ]] || fail "round $i: no flush waited for the row lock"
	wait "$poster" || fail "round $i: the flush whose connection ended failed"
	wait "$holder"
	batches+=("busy-$i")
	kill -0 "$p1" 2>/dev/null || fail "round $i: the collector stopped"
	echo "  round $i: password rotated, idle and busy connections ended, both posts 200"
done
stop "$p1"
reference 3 "${batches[@]}"
same 3
echo "e2e-pg: PASS"
