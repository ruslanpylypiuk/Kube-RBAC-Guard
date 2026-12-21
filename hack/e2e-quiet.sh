#!/usr/bin/env bash
# A collector that gets nothing while another writer of the cluster is busy
# records no quiet gap. No cluster is needed.
#
# Two collectors, started a second apart, follow a/audit.log and b/audit.log
# into one new database with --quiet-gap 30s. The script writes records with
# stage times and audit IDs of its own: one at T to each log, then 59 to A
# from T+1s to T+59s, then, three seconds of wall clock later, one to B at
# T+60s. The window then has a record every second and no quiet gap. In the
# control, A gets no record after T, and B's silence from T to T+60s is a
# quiet gap. BIN=<binary> runs another build: the merge base of 6.9 records
# the quiet gap in the check too.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
SNAPSHOT=$ROOT/internal/report/testdata/snapshot.yaml
WORK=$(mktemp -d)
T=$(($(date +%s) - 120))
A=""
B=""

stop() { # pid
	if [[ -n $1 ]] && kill -0 "$1" 2>/dev/null; then
		kill -TERM "$1" 2>/dev/null || true
		wait "$1" 2>/dev/null || true
	fi
}

cleanup() {
	status=$?
	stop "$A"
	stop "$B"
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-quiet: FAIL, artifacts and logs kept in $WORK" >&2
	fi
}
trap cleanup EXIT

[[ -x $BIN ]] || { echo "e2e-quiet: $BIN missing, run make build" >&2; exit 1; }

# started <log> waits until the collector writing <log> reads its file.
started() {
	for _ in $(seq 1 100); do
		grep -q "reading audit.log from offset" "$1" && return 0
		sleep 0.1
	done
	echo "e2e-quiet: collector did not start:" >&2
	cat "$1" >&2
	return 1
}

# records <side> <first> <last> prints a record a second, at T+first to
# T+last.
records() {
	jq -nc --arg side "$1" --argjson t "$T" --argjson first "$2" --argjson last "$3" '
		range($first; $last + 1) as $s | ($t + $s | todate | sub("Z$"; ".000000Z")) as $at |
		{kind: "Event", apiVersion: "audit.k8s.io/v1", level: "Metadata", auditID: "e2e-quiet-\($side)-\($s)",
		 stage: "ResponseComplete", verb: "get", requestURI: "/api/v1/namespaces/demo/configmaps",
		 user: {username: "system:serviceaccount:demo:quiet", groups: ["system:serviceaccounts", "system:authenticated"]},
		 objectRef: {resource: "configmaps", namespace: "demo", apiVersion: "v1"},
		 requestReceivedTimestamp: $at, stageTimestamp: $at, annotations: {"authorization.k8s.io/decision": "allow"}}'
}

report() { # dir
	"$BIN" report --db "$1/kbg.db" --format json --snapshot-file "$SNAPSHOT" --out "$1/report.json" 2>>"$1/report.log"
}

# run <name> <A's last record, seconds after T> runs the scenario and writes
# the report of the window to <name>/report.json.
run() {
	local name=$1 last=$2 dir=$WORK/$1 want
	want=$((last + 3))
	mkdir -p "$dir/a" "$dir/b"
	: >"$dir/a/audit.log"
	: >"$dir/b/audit.log"
	# Not through a function: one run in the background is a subshell, and
	# SIGTERM would stop the subshell and not the collector.
	"$BIN" collect --mode file --no-snapshot --metrics-listen "" --quiet-gap 30s --flush-interval 1s \
		--db "$dir/kbg.db" --audit-log "$dir/a/audit.log" >"$dir/a.log" 2>&1 &
	A=$!
	started "$dir/a.log"
	sleep 1
	"$BIN" collect --mode file --no-snapshot --metrics-listen "" --quiet-gap 30s --flush-interval 1s \
		--db "$dir/kbg.db" --audit-log "$dir/b/audit.log" >"$dir/b.log" 2>&1 &
	B=$!
	started "$dir/b.log"
	records a 0 0 >>"$dir/a/audit.log"
	records b 0 0 >>"$dir/b/audit.log"
	if [[ $last -gt 0 ]]; then
		records a 1 "$last" >>"$dir/a/audit.log"
	fi
	sleep 3
	records b 60 60 >>"$dir/b/audit.log"
	for _ in $(seq 1 60); do
		report "$dir" && [[ $(jq '.window.eventsSeen' "$dir/report.json") -eq $want ]] && break
		sleep 0.5
	done
	stop "$B"
	B=""
	stop "$A"
	A=""
	report "$dir"
	echo "  events: $(jq '.window.eventsSeen' "$dir/report.json"), want $want"
	jq -c '.window.gaps // []' "$dir/report.json" | sed 's/^/  gaps: /'
	[[ $(jq '.window.eventsSeen' "$dir/report.json") -eq $want ]] || { echo "e2e-quiet: $name: want $want events" >&2; return 1; }
}

# quiet <name> prints the window's quiet gaps, one "from to" line each, in
# seconds after T.
quiet() {
	jq -r --argjson t "$T" '.window.gaps // [] | .[] | select(.quiet) |
		"\((.from | sub("\\.[0-9]+"; "") | fromdate) - $t) \((.to | sub("\\.[0-9]+"; "") | fromdate) - $t)"' "$WORK/$1/report.json"
}

echo "== control: A gets nothing after T, and B nothing from T to T+60s"
run control 0
[[ $(quiet control) == "0 60" ]] || { echo "e2e-quiet: control: want one quiet gap from T to T+60s" >&2; exit 1; }
echo "e2e-quiet: control: one quiet gap from T to T+60s"

echo "== check: A gets a record every second from T to T+59s, B nothing from T to T+60s"
run check 59
if [[ -n $(quiet check) ]]; then
	echo "e2e-quiet: check: quiet gaps, in seconds after T: $(quiet check | paste -sd, -)" >&2
	exit 1
fi
echo "e2e-quiet: check: no quiet gap"

echo "e2e-quiet: PASS"
