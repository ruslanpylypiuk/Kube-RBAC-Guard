#!/usr/bin/env bash
# Two collectors started together on a new SQLite database both run. Each
# round starts two one-shot file collectors at once, each on its own copy of
# the kind fixture, then a third run on one copy reads the window both wrote.
# No cluster is needed. BIN=<binary> runs another build, ROUNDS=<n> sets the
# number of rounds.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
ROUNDS=${ROUNDS:-20}
FIXTURE=$ROOT/internal/audit/testdata/kind-events.jsonl
WORK=$(mktemp -d)

cleanup() {
	status=$?
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-start: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

[[ -x $BIN ]] || { echo "e2e-start: $BIN missing, run make build" >&2; exit 1; }

collect() {
	"$BIN" collect --mode file --follow=false --no-snapshot --metrics-listen "" --db "$1" --audit-log "$2"
}

lost=0
for round in $(seq 1 "$ROUNDS"); do
	dir=$WORK/$round
	mkdir -p "$dir/a" "$dir/b"
	cp "$FIXTURE" "$dir/a/audit.log"
	cp "$FIXTURE" "$dir/b/audit.log"
	sides=(a b)
	pids=()
	for side in "${sides[@]}"; do
		collect "$dir/kbg.db" "$dir/$side/audit.log" >"$dir/$side.log" 2>&1 &
		pids+=($!)
	done
	failed=0
	for i in 0 1; do
		if ! wait "${pids[$i]}"; then
			failed=1
			echo "round $round: collector ${sides[$i]} failed: $(tail -1 "$dir/${sides[$i]}.log")"
		fi
	done
	if [[ $failed -ne 0 ]]; then
		lost=$((lost + 1))
		continue
	fi
	collect "$dir/kbg.db" "$dir/a/audit.log" >"$dir/third.log" 2>&1
	if ! grep -q " 22 events seen" "$dir/third.log"; then
		echo "round $round: the third run did not log 22 events seen:" >&2
		cat "$dir/third.log" >&2
		exit 1
	fi
done

echo "e2e-start: both collectors ran in $((ROUNDS - lost)) of $ROUNDS rounds"
if [[ $lost -ne 0 ]]; then
	exit 1
fi
echo "e2e-start: PASS"
