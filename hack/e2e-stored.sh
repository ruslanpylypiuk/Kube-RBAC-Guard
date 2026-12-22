#!/usr/bin/env bash
# A cluster's stored RBAC gives the report its API gives, outlives the
# cluster, and is refused once it is too old. It runs on the kind cluster from
# `make kind-up`, or with RUNTIME=k3d the k3d cluster from `make k3s-up`, and
# stops that cluster's node for about two minutes.
#
# 1. A collector on the host runs with --publish-snapshot through the
#    scenario of hack/lib/demo.sh. Its report with --rbac stored passes the
#    pass predicate and equals the one with --rbac live taken next.
# 2. The peak memory of a collector with --publish-snapshot is at most
#    MAX_MORE_MIB (16) above that of one without. BASE_BIN=<binary> measures
#    another build first, such as the merge base's.
# 3. The node is stopped. --rbac live fails, and --rbac stored still gives the
#    same report. Past --max-rbac-age 1m it is refused, and says how old the
#    RBAC is. The node is started again.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUNTIME=${RUNTIME:-kind}
case $RUNTIME in
kind) CLUSTER=${CLUSTER:-kuberbacguard} NODE=${CLUSTER:-kuberbacguard}-control-plane AUDIT_LOG=${AUDIT_LOG:-$ROOT/.kind-audit/audit.log} ;;
k3d) CLUSTER=${CLUSTER:-krg-k3s} NODE=k3d-${CLUSTER:-krg-k3s}-server-0 AUDIT_LOG=${AUDIT_LOG:-$ROOT/.k3s-audit/audit.log} ;;
*) echo "e2e-stored: RUNTIME must be kind or k3d" >&2 && exit 1 ;;
esac
CTX=${CTX:-$RUNTIME-$CLUSTER}
BIN=${BIN:-$ROOT/bin/kuberbacguard}
MAX_MORE_MIB=${MAX_MORE_MIB:-16}
WORK=$(mktemp -d)
DB=$WORK/kbg.db
COLLECTOR=""
STOPPED=""
# shellcheck source=lib/demo.sh
source "$ROOT/hack/lib/demo.sh"

start_node() {
	docker start "$NODE" >/dev/null
	STOPPED=""
}

cleanup() {
	status=$?
	if [[ -n $COLLECTOR ]]; then
		kill -TERM "$COLLECTOR" 2>/dev/null || true
		wait "$COLLECTOR" 2>/dev/null || true
	fi
	[[ -z $STOPPED ]] || start_node
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-stored: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

fail() {
	echo "e2e-stored: $*" >&2
	exit 1
}

COLLECT=("$BIN" collect --db "$DB" --cluster "$CLUSTER" --context "$CTX" --audit-log "$AUDIT_LOG" --metrics-listen "" --publish-snapshot)

# drain reads the rest of the audit log and stores the RBAC of now.
drain() {
	"${COLLECT[@]}" --follow=false >>"$WORK/collect.log" 2>&1 || { cat "$WORK/collect.log" >&2; fail "collect failed"; }
	published=$(date +%s)
}

live() { # out
	"$BIN" report --db "$DB" --cluster "$CLUSTER" --context "$CTX" --format json --out "$1"
}

# stored has no kubeconfig to find, so it cannot reach the cluster.
stored() { # out [flags]
	env KUBECONFIG="$WORK/none" HOME="$WORK" "$BIN" report --rbac stored --db "$DB" --cluster "$CLUSTER" --format json --out "$@"
}

# peak <binary> [flags] prints the peak memory in KiB of a collector that
# reads the audit log from its start and follows it for 45 seconds, reading
# RBAC every 10.
peak() {
	local dir
	dir=$(mktemp -d "$WORK/peak.XXXXXX")
	/usr/bin/time -f %M -o "$dir/kib" timeout --foreground -s TERM 45 "$1" collect --db "$dir/kbg.db" --cluster "$CLUSTER" --context "$CTX" \
		--audit-log "$AUDIT_LOG" --metrics-listen "" --snapshot-refresh 10s "${@:2}" >"$dir/log" 2>&1 || true
	grep -q 'events seen' "$dir/log" || { cat "$dir/log" >&2; return 1; }
	tail -1 "$dir/kib"
}

mib() { awk -v k="$1" 'BEGIN { printf "%.1f", k / 1024 }'; }

[[ -x $BIN ]] || fail "$BIN missing, run make build"
[[ -r $AUDIT_LOG ]] || fail "cannot read the audit log $AUDIT_LOG: make kind-up writes it, on Linux as root with mode 0600"
command -v /usr/bin/time >/dev/null || fail "/usr/bin/time missing: it measures peak memory"
docker inspect "$NODE" >/dev/null || fail "no container $NODE"

echo "== 1. --rbac stored against --rbac live, with the cluster up"
demo_setup
"${COLLECT[@]}" --start=end --flush-interval=1s --poll-interval=200ms >"$WORK/collect.log" 2>&1 &
COLLECTOR=$!
for _ in $(seq 1 100); do
	grep -q "reading audit.log from offset" "$WORK/collect.log" && break
	kill -0 "$COLLECTOR" 2>/dev/null || { cat "$WORK/collect.log" >&2; fail "the collector did not start"; }
	sleep 0.1
done
step "acting as system:serviceaccount:demo:excess"
demo_kubeconfig
demo_list
demo_get
demo_watch
demo_exec
demo_apply
sleep 3
kill -TERM "$COLLECTOR"
wait "$COLLECTOR"
COLLECTOR=""
# From here on nothing moves the window, so the two reports can be equal.
drain
stored "$WORK/stored.json"
live "$WORK/live.json"
echo "  both read $(($(date +%s) - published))s after the collector stopped"
"$ROOT/hack/lib/report-eq.sh" "$WORK/stored.json" "$WORK/live.json" || fail "the report from stored RBAC differs from the live one"
jq -r '"  equal: \(.window.eventsSeen) events seen, \(.subjects | length) subjects, \(.summary.unused) unused, \(.warnings | length) warnings"' "$WORK/stored.json"
demo_check "$WORK/stored.json" || fail "the report from stored RBAC fails the pass predicate"

echo "== 2. peak memory of a collector for 45s, RBAC read every 10s"
[[ -z ${BASE_BIN:-} ]] || echo "  $BASE_BIN: $(mib "$(peak "$BASE_BIN")") MiB"
without=$(peak "$BIN")
with=$(peak "$BIN" --publish-snapshot)
echo "  without --publish-snapshot $(mib "$without") MiB, with it $(mib "$with") MiB (fails above $MAX_MORE_MIB MiB more)"
((with - without <= MAX_MORE_MIB * 1024)) || fail "--publish-snapshot costs $(mib $((with - without))) MiB"

echo "== 3. the cluster is stopped"
drain
live "$WORK/before.json"
STOPPED=1
docker stop "$NODE" >/dev/null
if live "$WORK/none.json" 2>"$WORK/live.err"; then
	fail "--rbac live read a stopped cluster"
fi
echo "  --rbac live: $(cut -c1-120 "$WORK/live.err")..."
stored "$WORK/after.json"
"$ROOT/hack/lib/report-eq.sh" "$WORK/after.json" "$WORK/before.json" || fail "the report from stored RBAC changed when the cluster stopped"
echo "  --rbac stored: the report from before the stop"
wait=$((published + 65 - $(date +%s)))
[[ $wait -le 0 ]] || sleep "$wait"
if stored "$WORK/none.json" --max-rbac-age 1m 2>"$WORK/stored.err"; then
	fail "--max-rbac-age 1m accepted RBAC read $(($(date +%s) - published))s ago"
fi
[[ ! -e $WORK/none.json ]] || fail "a refused report was written"
grep -Eq 'was last read from the API at .*, [0-9hms ]+ ago' "$WORK/stored.err" || { cat "$WORK/stored.err" >&2; fail "the refusal does not say how old the RBAC is"; }
echo "  --max-rbac-age 1m, $(($(date +%s) - published))s later: $(cat "$WORK/stored.err")"
start_node
for _ in $(seq 1 60); do
	k get --raw /readyz >/dev/null 2>&1 && break
	sleep 2
done
drain
stored "$WORK/again.json" --max-rbac-age 1m || fail "the RBAC stored since the cluster is back is refused"
echo "  the cluster is back, and so is the report"
echo "e2e-stored: PASS"
