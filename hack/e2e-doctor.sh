#!/usr/bin/env bash
# doctor on a live cluster: it passes a setup that is in order, and names what
# is wrong with one that is not. The script creates the kind cluster
# krg-doctor, or $CLUSTER, and deletes it. About two minutes.
#
# The API server runs with a policy that has most forms of a rule, so that
# doctor's comparison of the log with the policy file says something: each of
# the last events must have the level and the stage that the policy gives it.
set -euo pipefail

CLUSTER=${CLUSTER:-krg-doctor}
CTX=kind-$CLUSTER
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
WORK=$(mktemp -d)
AUDIT_LOG=$WORK/.kind-audit/audit.log
POLICY=$WORK/hack/kind/audit-policy.yaml
COLLECTOR=""
CREATED=""
failures=0
# The cluster's context stays out of the caller's kubeconfig.
export KUBECONFIG=$WORK/kubeconfig
# shellcheck source=lib/demo.sh
source "$ROOT/hack/lib/demo.sh"

cleanup() {
	status=$?
	if [[ -n $COLLECTOR ]] && kill -0 "$COLLECTOR" 2>/dev/null; then
		kill -TERM "$COLLECTOR" 2>/dev/null || true
		wait "$COLLECTOR" 2>/dev/null || true
	fi
	[[ -z $CREATED ]] || kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-doctor: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

fail() {
	echo "e2e-doctor: $*" >&2
	exit 1
}

[[ -x $BIN ]] || fail "$BIN missing, run make build"
if grep -qx "$CLUSTER" <<<"$(kind get clusters 2>/dev/null)"; then
	fail "cluster $CLUSTER exists: this script creates it and deletes it"
fi

step "creating the kind cluster $CLUSTER"
# The kind config mounts paths relative to the working directory.
mkdir -p "$WORK/hack/kind" "$WORK/.kind-audit"
cat >"$POLICY" <<'YAML'
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
- {level: Metadata, verbs: [watch], omitStages: [ResponseStarted], namespaces: [kube-system]}
- {level: Request, userGroups: ["system:serviceaccounts:kube-system"], verbs: [create, update, patch, delete]}
- {level: Metadata, resources: [{group: "", resources: [secrets, configmaps, serviceaccounts/token]}, {group: authentication.k8s.io}]}
- {level: Request, users: ["system:kube-scheduler"], resources: [{group: "", resources: ["*/status", "pods/*"]}]}
- {level: RequestResponse, namespaces: [demo], verbs: [create]}
- {level: Request, resources: [{group: coordination.k8s.io, resources: [leases], resourceNames: [kube-scheduler]}]}
- {level: Request, nonResourceURLs: ["/healthz*", /version]}
- {level: Metadata}
YAML
CREATED=1
(cd "$WORK" && kind create cluster --name "$CLUSTER" --config "$ROOT/hack/kind/cluster.yaml" --wait 120s) >"$WORK/up.log" 2>&1 ||
	{ tail -30 "$WORK/up.log" >&2; fail "no cluster"; }
# On Linux the API server writes the bind-mounted log as root with mode 0600.
if [[ ! -r $AUDIT_LOG ]] && sudo -n true 2>/dev/null; then
	sudo chmod a+rx "$(dirname "$AUDIT_LOG")"
	sudo chmod a+r "$AUDIT_LOG"
fi
[[ -r $AUDIT_LOG ]] || fail "cannot read $AUDIT_LOG"

expect() { # description, got, want
	if [[ $2 == "$3" ]]; then
		printf '  PASS  %-44s %s\n' "$1" "$2"
	else
		printf '  FAIL  %-44s got %s, want %s\n' "$1" "$2" "$3"
		failures=$((failures + 1))
	fi
}

# doctor runs it on the setup of this script, and $@ in place of its flags.
doctor() {
	code=0
	"$BIN" doctor --context "$CTX" --audit-log "$AUDIT_LOG" --audit-policy-file "$POLICY" --db "$WORK/kbg.db" --cluster "$CLUSTER" "$@" \
		>"$WORK/doctor.txt" 2>&1 || code=$?
}
line() { grep -E "^(PASS|WARN|FAIL)  $1 " "$WORK/doctor.txt" | tr -s ' '; }
status() { line "$1" | cut -d' ' -f1; }

step "before the collector ran"
doctor
expect "exit code" "$code" 0
expect "database" "$(status database)" WARN

demo_setup
demo_kubeconfig
step "with a collector that records"
"$BIN" collect --db "$WORK/kbg.db" --cluster "$CLUSTER" --context "$CTX" --audit-log "$AUDIT_LOG" --metrics-listen= \
	--flush-interval=1s --poll-interval=200ms >"$WORK/collect.log" 2>&1 &
COLLECTOR=$!
demo_get
demo_list
demo_watch
demo_exec
demo_apply
sleep 4
doctor
cat "$WORK/doctor.txt"
expect "exit code" "$code" 0
expect "checks that passed" "$(grep -c '^PASS' "$WORK/doctor.txt")" 10
expect "events like the policy, of the sample" "$(line "policy in force" | grep -Eo 'each of the [0-9]+')" \
	"each of the $(line "audit log" | grep -Eo '[0-9]+ events' | cut -d' ' -f1)"

step "with the policy of another cluster"
sed 's/{level: Metadata}$/{level: None, verbs: [get]}/' "$POLICY" >"$WORK/other-policy.yaml"
doctor --audit-policy-file "$WORK/other-policy.yaml"
expect "exit code" "$code" 1
expect "policy in force" "$(status "policy in force")" FAIL
line "policy in force" | sed 's/^/        /'

step "as a ServiceAccount that may not list the RBAC"
doctor --kubeconfig "$WORK/excess.kubeconfig" --context e2e
expect "exit code" "$code" 1
expect "permissions" "$(line permissions | cut -d' ' -f1-10)" "FAIL permissions system:serviceaccount:demo:excess may not list roles, clusterroles, rolebindings, clusterrolebindings"

step "with RBAC written without managedFields"
k get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml >"$WORK/rbac.yaml"
doctor --snapshot-file "$WORK/rbac.yaml"
expect "exit code" "$code" 1
expect "managedFields" "$(status managedFields)" FAIL

if [[ $failures -ne 0 ]]; then
	cat "$WORK/doctor.txt"
	echo "e2e-doctor: $failures check(s) failed"
	exit 1
fi
echo "e2e-doctor: PASS"
