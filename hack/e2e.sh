#!/usr/bin/env bash
# End-to-end check with the collector as a host process, on the kind cluster
# from `make kind-up` or the k3d cluster from `make k3s-up`. It runs the
# demo/excess scenario in hack/lib/demo.sh and asserts its pass predicate.
# KEEP_DB=<file> copies the collected database there when the run passes.
set -euo pipefail

CLUSTER=${CLUSTER:-kuberbacguard}
CTX=${CTX:-kind-$CLUSTER}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$ROOT/bin/kuberbacguard
AUDIT_LOG=${AUDIT_LOG:-$ROOT/.kind-audit/audit.log}
WORK=$(mktemp -d)
DB=$WORK/kbg.db
COLLECTOR=""
# shellcheck source=lib/demo.sh
source "$ROOT/hack/lib/demo.sh"

cleanup() {
	status=$?
	if [[ -n $COLLECTOR ]] && kill -0 "$COLLECTOR" 2>/dev/null; then
		kill -TERM "$COLLECTOR" 2>/dev/null || true
		wait "$COLLECTOR" 2>/dev/null || true
	fi
	if [[ $status -eq 0 ]]; then
		if [[ -n ${KEEP_DB:-} ]]; then cp "$DB" "$KEEP_DB"; fi
		rm -rf "$WORK"
	else
		echo "e2e: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

[[ -x $BIN ]] || { echo "e2e: $BIN missing, run make build" >&2; exit 1; }
[[ -f $AUDIT_LOG ]] || { echo "e2e: audit log $AUDIT_LOG missing, run make kind-up" >&2; exit 1; }
# On Linux the API server writes the bind-mounted log as root with mode 0600.
if [[ ! -r $AUDIT_LOG ]] && sudo -n true 2>/dev/null; then
	sudo chmod a+rx "$(dirname "$AUDIT_LOG")"
	sudo chmod a+r "$AUDIT_LOG"
fi
[[ -r $AUDIT_LOG ]] || { echo "e2e: cannot read $AUDIT_LOG" >&2; exit 1; }

demo_setup

step "starting the collector at the end of the audit log"
"$BIN" collect --db "$DB" --cluster "$CLUSTER" --audit-log "$AUDIT_LOG" --context "$CTX" \
	--start=end --flush-interval=1s --poll-interval=200ms --metrics-listen= >"$WORK/collect.log" 2>&1 &
COLLECTOR=$!
for _ in $(seq 1 100); do
	grep -q "reading audit.log from offset" "$WORK/collect.log" && break
	kill -0 "$COLLECTOR" 2>/dev/null || { cat "$WORK/collect.log" >&2; exit 1; }
	sleep 0.1
done
grep -q "reading audit.log from offset" "$WORK/collect.log" || { echo "e2e: collector did not start" >&2; cat "$WORK/collect.log" >&2; exit 1; }

step "acting as system:serviceaccount:demo:excess"
demo_kubeconfig
demo_list
demo_get
demo_watch
demo_exec
demo_apply

step "stopping the collector, then draining from its cursor"
sleep 3
kill -TERM "$COLLECTOR"
wait "$COLLECTOR"
COLLECTOR=""
"$BIN" collect --db "$DB" --cluster "$CLUSTER" --audit-log "$AUDIT_LOG" --context "$CTX" --follow=false --metrics-listen= >>"$WORK/collect.log" 2>&1
grep -E "reading|rotated|gap|window" "$WORK/collect.log" | sed 's/^/  /'

step "writing the report"
"$BIN" report --db "$DB" --cluster "$CLUSTER" --context "$CTX" --format json --out "$WORK/report.json"
"$BIN" report --db "$DB" --cluster "$CLUSTER" --context "$CTX" --format markdown --out "$WORK/report.md"

step "checking the pass predicate"
failures=0
demo_check "$WORK/report.json" || failures=$?
echo
demo_markdown "$WORK/report.md"
if [[ $failures -ne 0 ]]; then
	echo "e2e: $failures check(s) failed"
	exit 1
fi
echo "e2e: PASS"
