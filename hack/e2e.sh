#!/usr/bin/env bash
# End-to-end check on the kind cluster from `make kind-up`.
#
# ServiceAccount demo/excess is granted get,list,watch,create,delete on pods,
# get on secrets, and get,create on pods/exec. As that ServiceAccount the
# script runs get pods, get pod, a brief watch, and exec. It passes when the
# report marks get,list,watch pods and get,create pods/exec Used,
# create,delete pods and get secrets Unused, and suggests get,list,watch on pods.
set -euo pipefail

CLUSTER=${CLUSTER:-kuberbacguard}
CTX=${CTX:-kind-$CLUSTER}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$ROOT/bin/kuberbacguard
AUDIT_LOG=${AUDIT_LOG:-$ROOT/.kind-audit/audit.log}
POD_IMAGE=${POD_IMAGE:-busybox:1.37}
WORK=$(mktemp -d)
DB=$WORK/kbg.db
COLLECTOR=""

cleanup() {
	status=$?
	if [[ -n $COLLECTOR ]] && kill -0 "$COLLECTOR" 2>/dev/null; then
		kill -TERM "$COLLECTOR" 2>/dev/null || true
		wait "$COLLECTOR" 2>/dev/null || true
	fi
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

k() { kubectl --context "$CTX" "$@"; }
step() { echo "e2e: $*"; }

[[ -x $BIN ]] || { echo "e2e: $BIN missing, run make build" >&2; exit 1; }
[[ -f $AUDIT_LOG ]] || { echo "e2e: audit log $AUDIT_LOG missing, run make kind-up" >&2; exit 1; }
# On Linux the API server writes the bind-mounted log as root with mode 0600.
if [[ ! -r $AUDIT_LOG ]] && sudo -n true 2>/dev/null; then
	sudo chmod a+rx "$(dirname "$AUDIT_LOG")"
	sudo chmod a+r "$AUDIT_LOG"
fi
[[ -r $AUDIT_LOG ]] || { echo "e2e: cannot read $AUDIT_LOG" >&2; exit 1; }

step "creating demo/excess"
k delete namespace demo --ignore-not-found --wait=true >/dev/null
k create namespace demo >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: excess, namespace: demo}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: excess, namespace: demo}
rules:
- {apiGroups: [""], resources: [pods], verbs: [get, list, watch, create, delete]}
- {apiGroups: [""], resources: [secrets], verbs: [get]}
- {apiGroups: [""], resources: [pods/exec], verbs: [get, create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: excess, namespace: demo}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: excess}
subjects:
- {kind: ServiceAccount, name: excess, namespace: demo}
---
apiVersion: v1
kind: Pod
metadata: {name: target, namespace: demo}
spec:
  terminationGracePeriodSeconds: 1
  containers:
  - {name: main, image: $POD_IMAGE, imagePullPolicy: IfNotPresent, command: [sleep, "3600"]}
EOF
k -n demo wait --for=condition=Ready pod/target --timeout=180s >/dev/null

step "starting the collector at the end of the audit log"
"$BIN" collect --db "$DB" --cluster "$CLUSTER" --audit-log "$AUDIT_LOG" --context "$CTX" \
	--start=end --flush-interval=1s --poll-interval=200ms >"$WORK/collect.log" 2>&1 &
COLLECTOR=$!
for _ in $(seq 1 100); do
	grep -q "reading audit.log from offset" "$WORK/collect.log" && break
	kill -0 "$COLLECTOR" 2>/dev/null || { cat "$WORK/collect.log" >&2; exit 1; }
	sleep 0.1
done
grep -q "reading audit.log from offset" "$WORK/collect.log" || { echo "e2e: collector did not start" >&2; cat "$WORK/collect.log" >&2; exit 1; }

step "acting as system:serviceaccount:demo:excess"
KCFG=$WORK/excess.kubeconfig
kubectl config view --raw --minify --context "$CTX" -o json >"$WORK/admin.json"
SERVER=$(jq -r '.clusters[0].cluster.server' "$WORK/admin.json")
jq -r '.clusters[0].cluster["certificate-authority-data"]' "$WORK/admin.json" | base64 -d >"$WORK/ca.crt"
TOKEN=$(k -n demo create token excess --duration=10m)
kubectl config --kubeconfig="$KCFG" set-cluster e2e --server="$SERVER" --certificate-authority="$WORK/ca.crt" --embed-certs=true >/dev/null
kubectl config --kubeconfig="$KCFG" set-credentials excess --token="$TOKEN" >/dev/null
kubectl config --kubeconfig="$KCFG" set-context e2e --cluster=e2e --user=excess --namespace=demo >/dev/null
kubectl config --kubeconfig="$KCFG" use-context e2e >/dev/null
sa() { kubectl --kubeconfig="$KCFG" --cache-dir="$WORK/kube-cache" "$@"; }

[[ $(sa auth whoami -o jsonpath='{.status.userInfo.username}') == system:serviceaccount:demo:excess ]] ||
	{ echo "e2e: token does not authenticate as the ServiceAccount" >&2; exit 1; }
sa get pods >/dev/null
sa get pod target >/dev/null
# Background kubectl itself, not the sa function, so kill reaches it.
kubectl --kubeconfig="$KCFG" --cache-dir="$WORK/kube-cache" get pods -w >/dev/null 2>&1 &
WATCH=$!
sleep 3
kill "$WATCH" 2>/dev/null || true
wait "$WATCH" 2>/dev/null || true
sa exec target -- true

step "stopping the collector, then draining from its cursor"
sleep 3
kill -TERM "$COLLECTOR"
wait "$COLLECTOR"
COLLECTOR=""
"$BIN" collect --db "$DB" --cluster "$CLUSTER" --audit-log "$AUDIT_LOG" --context "$CTX" --follow=false >>"$WORK/collect.log" 2>&1
grep -E "reading|rotated|gap|window" "$WORK/collect.log" | sed 's/^/  /'

step "writing the report"
"$BIN" report --db "$DB" --cluster "$CLUSTER" --context "$CTX" --format json --out "$WORK/report.json"
"$BIN" report --db "$DB" --cluster "$CLUSTER" --context "$CTX" --format markdown --out "$WORK/report.md"

RULES='.subjects[]
	| select(.subject == {"kind": "ServiceAccount", "name": "excess", "namespace": "demo"})
	| .bindings[]
	| select(.binding == {"kind": "RoleBinding", "namespace": "demo", "name": "excess"}
		and .role == {"kind": "Role", "namespace": "demo", "name": "excess"})
	| .rules[]'
failures=0
expect() { # description, jq filter, expected value
	local got
	got=$(jq -c "$2" "$WORK/report.json")
	if [[ $got == "$3" ]]; then
		printf '  PASS  %-36s %s\n' "$1" "$got"
	else
		printf '  FAIL  %-36s got %s, want %s\n' "$1" "$got" "$3"
		failures=$((failures + 1))
	fi
}
permission() { # verb resource
	echo "[$RULES | .permissions[] | select(.apiGroup == \"\" and .resource == \"$2\" and .verb == \"$1\") | .verdict]"
}
rule() { # resource
	echo "[$RULES | select(.rule.resources == [\"$1\"])"
}

step "checking the pass predicate"
for v in get list watch; do expect "$v pods" "$(permission "$v" pods)" '["Used"]'; done
for v in get create; do expect "$v pods/exec" "$(permission "$v" pods/exec)" '["Used"]'; done
for v in create delete; do expect "$v pods" "$(permission "$v" pods)" '["Unused"]'; done
expect "get secrets" "$(permission get secrets)" '["Unused"]'
expect "pods/exec rule verdict" "$(rule pods/exec) | .verdict]" '["Used"]'
expect "secrets rule verdict" "$(rule secrets) | .verdict]" '["Unused"]'
expect "pods rule suggestion" "$(rule pods) | .suggestion | {action, rules}]" \
	'[{"action":"NarrowRule","rules":[{"verbs":["get","list","watch"],"apiGroups":[""],"resources":["pods"]}]}]'

echo
sed -n '/^### ServiceAccount:demo\/excess/,/^### /p' "$WORK/report.md" | sed '$d'
if [[ $failures -ne 0 ]]; then
	echo "e2e: $failures check(s) failed"
	exit 1
fi
echo "e2e: PASS"
