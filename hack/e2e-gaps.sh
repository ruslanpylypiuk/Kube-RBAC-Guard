#!/usr/bin/env bash
# A window lists its gaps in one order, whichever collector flushed first.
# Two file collectors on one database each record "audit.log is shorter than
# the saved offset". In the control, A runs to its end before B starts. In the
# check, A holds its earlier gap until B has flushed its later one. Both must
# list the earlier gap first. No cluster is needed. BIN=<binary> runs another
# build.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
FIXTURE=$ROOT/internal/audit/testdata/kind-events.jsonl
SNAPSHOT=$ROOT/internal/report/testdata/snapshot.yaml
WORK=$(mktemp -d)
HELD=""

cleanup() {
	status=$?
	if [[ -n $HELD ]] && kill -0 "$HELD" 2>/dev/null; then
		kill -TERM "$HELD" 2>/dev/null || true
		wait "$HELD" 2>/dev/null || true
	fi
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-gaps: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

[[ -x $BIN ]] || { echo "e2e-gaps: $BIN missing, run make build" >&2; exit 1; }

collect() {
	local db=$1 log=$2
	shift 2
	"$BIN" collect --mode file --no-snapshot --metrics-listen "" --db "$db" --audit-log "$log" "$@"
}

# prepare <dir> leaves a/audit.log and b/audit.log each with a saved cursor
# past its end and a window with no event, then appends the fixture to b.
prepare() {
	local dir=$1 long side first
	long=$(head -c 65536 /dev/zero | tr '\0' x)
	for side in a b; do
		mkdir -p "$dir/$side"
		printf 'not json\n%s\n' "$long" >"$dir/$side/audit.log"
		collect "$dir/kbg.db" "$dir/$side/audit.log" --follow=false >>"$dir/setup.log" 2>&1
		first=$(head -n 1 "$dir/$side/audit.log")
		printf '%s\n' "$first" >"$dir/$side/audit.log"
	done
	cat "$FIXTURE" >>"$dir/b/audit.log"
}

# earlier_first <name> writes the report of that run and fails unless it
# lists two gaps, the earlier end first.
earlier_first() {
	local name=$1 dir=$WORK/$1 first second
	"$BIN" report --db "$dir/kbg.db" --format json --snapshot-file "$SNAPSHOT" --out "$dir/report.json"
	jq -c '.window.gaps' "$dir/report.json" | sed 's/^/  gaps: /'
	if [[ $(jq '.window.gaps | length' "$dir/report.json") -ne 2 ]]; then
		echo "e2e-gaps: $name: want two gaps" >&2
		return 1
	fi
	first=$(jq -r '.window.gaps[0].to | sub("\\.[0-9]+"; "") | fromdate' "$dir/report.json")
	second=$(jq -r '.window.gaps[1].to | sub("\\.[0-9]+"; "") | fromdate' "$dir/report.json")
	if [[ $first -ge $second ]]; then
		echo "e2e-gaps: $name: the later gap is listed first" >&2
		return 1
	fi
	echo "e2e-gaps: $name: the earlier gap is listed first"
}

echo "== control: A runs to its end before B starts"
prepare "$WORK/control"
collect "$WORK/control/kbg.db" "$WORK/control/a/audit.log" --follow=false >"$WORK/control/a.log" 2>&1
sleep 2
collect "$WORK/control/kbg.db" "$WORK/control/b/audit.log" --follow=false >"$WORK/control/b.log" 2>&1
earlier_first control

echo "== check: A holds its earlier gap until B has flushed"
prepare "$WORK/held"
# Not through collect: a function run in the background is a subshell, and
# SIGTERM would stop the subshell and not the collector.
"$BIN" collect --mode file --no-snapshot --metrics-listen "" --db "$WORK/held/kbg.db" --audit-log "$WORK/held/a/audit.log" \
	--flush-interval 1h >"$WORK/held/a.log" 2>&1 &
HELD=$!
for _ in $(seq 1 100); do
	grep -q "shorter than the saved offset" "$WORK/held/a.log" && break
	kill -0 "$HELD" 2>/dev/null || { cat "$WORK/held/a.log" >&2; exit 1; }
	sleep 0.1
done
grep -q "shorter than the saved offset" "$WORK/held/a.log" || { echo "e2e-gaps: A recorded no gap" >&2; exit 1; }
sleep 2
collect "$WORK/held/kbg.db" "$WORK/held/b/audit.log" --follow=false >"$WORK/held/b.log" 2>&1
kill -TERM "$HELD"
wait "$HELD"
HELD=""
earlier_first held

echo "e2e-gaps: PASS"
