#!/usr/bin/env bash
# A named grant used only through a collector that does not know its pattern
# reads Unobservable, whichever collector flushed last. On the kind cluster
# from `make kind-up`, or on k3d with CLUSTER, CTX and AUDIT_LOG set as for
# `make e2e-k3s`.
#
# A Role lets ServiceAccount demo/named get ConfigMap x by resourceNames,
# before any collector starts. A splitter copies the audit log's lines of that
# ServiceAccount to b/audit.log and every other line to a/audit.log. Collector
# B follows b/audit.log with --no-snapshot, so it records no object names.
# Collector A follows a/audit.log and reads RBAC. Both write one new database.
# The ServiceAccount gets ConfigMap x three times. B stops, then A, so that A
# flushes last. BIN=<binary> runs another build: the merge base of 6.8 reads
# the named grant Unused.
set -euo pipefail

CLUSTER=${CLUSTER:-kuberbacguard}
CTX=${CTX:-kind-$CLUSTER}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
AUDIT_LOG=${AUDIT_LOG:-$ROOT/.kind-audit/audit.log}
WORK=$(mktemp -d)
DB=$WORK/kbg.db
SPLITTER=""
A=""
B=""
# shellcheck source=lib/demo.sh
source "$ROOT/hack/lib/demo.sh"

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
	stop "$SPLITTER"
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-names: FAIL, artifacts and logs kept in $WORK" >&2
	fi
}
trap cleanup EXIT

# started <log> waits until the collector writing <log> reads its file.
started() {
	for _ in $(seq 1 100); do
		grep -q "reading audit.log from offset" "$1" && return 0
		sleep 0.1
	done
	echo "e2e-names: collector did not start:" >&2
	cat "$1" >&2
	return 1
}

[[ -x $BIN ]] || { echo "e2e-names: $BIN missing, run make build" >&2; exit 1; }
[[ -f $AUDIT_LOG ]] || { echo "e2e-names: audit log $AUDIT_LOG missing, run make kind-up" >&2; exit 1; }
# On Linux the API server writes the bind-mounted log as root with mode 0600.
if [[ ! -r $AUDIT_LOG ]] && sudo -n true 2>/dev/null; then
	sudo chmod a+rx "$(dirname "$AUDIT_LOG")"
	sudo chmod a+r "$AUDIT_LOG"
fi
[[ -r $AUDIT_LOG ]] || { echo "e2e-names: cannot read $AUDIT_LOG" >&2; exit 1; }

step "creating demo/named, ConfigMap demo/x and a Role that gets it by name"
k create namespace demo --dry-run=client -o yaml | k apply -f - >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: named, namespace: demo}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: x, namespace: demo}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: named, namespace: demo}
rules:
- {apiGroups: [""], resources: [configmaps], resourceNames: [x], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: named, namespace: demo}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: named}
subjects:
- {kind: ServiceAccount, name: named, namespace: demo}
EOF
demo_kubeconfig named
# The window must start after the Role and binding were created, or their
# lifetime alone makes the grant Unobservable.
sleep 2

step "splitting the audit log: demo/named to b/audit.log, the rest to a/audit.log"
mkdir -p "$WORK/a" "$WORK/b"
: >"$WORK/a/audit.log"
: >"$WORK/b/audit.log"
# tail is the background job, so stopping it ends awk too.
tail -n 0 -F "$AUDIT_LOG" 2>/dev/null > >(awk -v a="$WORK/a/audit.log" -v b="$WORK/b/audit.log" '
	index($0, "\"user\":{\"username\":\"system:serviceaccount:demo:named\"") { print >> b; fflush(b); next }
	{ print >> a; fflush(a) }') &
SPLITTER=$!

step "collector B on b/audit.log without RBAC, then collector A on a/audit.log"
"$BIN" collect --mode file --no-snapshot --db "$DB" --cluster "$CLUSTER" --audit-log "$WORK/b/audit.log" \
	--flush-interval=1s --poll-interval=200ms --metrics-listen= >"$WORK/b.log" 2>&1 &
B=$!
started "$WORK/b.log"
"$BIN" collect --mode file --db "$DB" --cluster "$CLUSTER" --audit-log "$WORK/a/audit.log" --context "$CTX" \
	--flush-interval=1s --poll-interval=200ms --metrics-listen= >"$WORK/a.log" 2>&1 &
A=$!
started "$WORK/a.log"

step "demo/named gets ConfigMap x three times"
for _ in 1 2 3; do
	kubectl --kubeconfig="$WORK/named.kubeconfig" --cache-dir="$WORK/kube-cache" get configmap x >/dev/null
done
gets=0
for _ in $(seq 1 100); do
	gets=$(grep -c '"verb":"get".*"objectRef":{"resource":"configmaps","namespace":"demo","name":"x"' "$WORK/b/audit.log" || true)
	((gets >= 3)) && break
	sleep 0.2
done
sleep 2

step "stopping B, then A, so that A flushes last"
stop "$B"
B=""
b_stopped=$(date +%s)
sleep 3
stop "$A"
A=""
"$BIN" report --db "$DB" --cluster "$CLUSTER" --context "$CTX" --format json --out "$WORK/report.json"

failures=0
check() { # description, got, want
	if [[ $2 == "$3" ]]; then
		printf '  PASS  %-44s %s\n' "$1" "$2"
	else
		printf '  FAIL  %-44s got %s, want %s\n' "$1" "$2" "$3"
		failures=$((failures + 1))
	fi
}
named='.subjects[] | select(.subject == {"kind": "ServiceAccount", "name": "named", "namespace": "demo"})
	| .bindings[] | select(.binding == {"kind": "RoleBinding", "namespace": "demo", "name": "named"})
	| .rules[] | select(.rule.resourceNames == ["x"])'
echo "  configmaps pattern: $(jq -c '[.window.namedResources[]? | select(.apiGroup == "" and .resource == "configmaps")]' "$WORK/report.json")"
check "B got the three gets of ConfigMap x" "$((gets >= 3))" 1
check "A flushed after B stopped" \
	"$(jq -r --argjson b "$b_stopped" '.window.end | sub("\\.[0-9]+"; "") | fromdate > $b' "$WORK/report.json")" true
check "the named grant" "$(jq -r "[$named | .verdict] | join(\",\")" "$WORK/report.json")" Unobservable
check "its reason names the object names" \
	"$(jq -r "[$named | .reason] | join(\",\")" "$WORK/report.json" | grep -c 'object names for configmaps were not recorded' || true)" 1

if [[ $failures -ne 0 ]]; then
	echo "e2e-names: $failures check(s) failed"
	exit 1
fi
echo "e2e-names: PASS"
