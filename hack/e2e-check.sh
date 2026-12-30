#!/usr/bin/env bash
# What check says a change refuses is what the API server refuses once the
# change is applied. The script creates the kind cluster krg-check, or
# $CLUSTER, and deletes it. About two minutes.
#
# 1. Two ServiceAccounts make requests while a collector follows the log.
# 2. For each change of their RBAC, check runs first. Then the change is
#    applied, and kubectl auth can-i asks the API server about each kind of
#    request that was made. The two lists of refused ones must be equal, and
#    the exit code 1 exactly when they are not empty.
# 3. check from a file and a copy of the database gives the same.
set -euo pipefail

CLUSTER=${CLUSTER:-krg-check}
CTX=kind-$CLUSTER
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
WORK=$(mktemp -d)
DB=$WORK/kbg.db
AUDIT_LOG=$WORK/.kind-audit/audit.log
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
		echo "e2e-check: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

fail() {
	echo "e2e-check: $*" >&2
	exit 1
}

[[ -x $BIN ]] || fail "$BIN missing, run make build"
if grep -qx "$CLUSTER" <<<"$(kind get clusters 2>/dev/null)"; then
	fail "cluster $CLUSTER exists: this script creates it and deletes it"
fi

step "creating the kind cluster $CLUSTER"
# The kind config mounts paths relative to the working directory.
mkdir -p "$WORK/hack/kind" "$WORK/.kind-audit"
cp "$ROOT/hack/kind/audit-policy.yaml" "$WORK/hack/kind/"
CREATED=1
(cd "$WORK" && kind create cluster --name "$CLUSTER" --config "$ROOT/hack/kind/cluster.yaml" --wait 120s) >"$WORK/up.log" 2>&1 ||
	{ tail -30 "$WORK/up.log" >&2; fail "no cluster"; }
# On Linux the API server writes the bind-mounted log as root with mode 0600.
if [[ ! -r $AUDIT_LOG ]] && sudo -n true 2>/dev/null; then
	sudo chmod a+rx "$(dirname "$AUDIT_LOG")"
	sudo chmod a+r "$AUDIT_LOG"
fi
[[ -r $AUDIT_LOG ]] || fail "cannot read $AUDIT_LOG"

# The RBAC as a pull request finds it, one file per object.
mkdir "$WORK/base"
cat >"$WORK/base/role.yaml" <<'YAML'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: excess, namespace: demo}
rules:
- {apiGroups: [""], resources: [pods], verbs: ["*"]}
- {apiGroups: [""], resources: [pods/exec], verbs: [get, create]}
- {apiGroups: [""], resources: [configmaps], resourceNames: [settings, spare], verbs: [get]}
YAML
cat >"$WORK/base/binding.yaml" <<'YAML'
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: excess, namespace: demo}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: excess}
subjects:
- {kind: ServiceAccount, name: excess, namespace: demo}
YAML
# krg-view gets its rules from krg-view-core, and viewer is bound to it.
cat >"$WORK/base/view.yaml" <<'YAML'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: krg-view}
aggregationRule: {clusterRoleSelectors: [{matchLabels: {krg/view: "true"}}]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: krg-view}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: krg-view}
subjects:
- {kind: ServiceAccount, name: viewer, namespace: demo}
YAML
cat >"$WORK/base/view-core.yaml" <<'YAML'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: krg-view-core, labels: {krg/view: "true"}}
rules:
- {apiGroups: [""], resources: [services, nodes], verbs: [get, list]}
- {apiGroups: [apps], resources: [deployments], verbs: [get, list]}
YAML

step "before the window: the RBAC and a pod"
k create namespace demo >/dev/null
for name in excess viewer; do k -n demo create serviceaccount "$name" >/dev/null; done
for name in settings spare; do k -n demo create configmap "$name" >/dev/null; done
k apply -f "$WORK/base" >/dev/null
k -n demo run target --image="$POD_IMAGE" --restart=Never --command -- sleep 3600 >/dev/null
k -n demo wait --for=condition=Ready pod/target --timeout=180s >/dev/null
demo_kubeconfig excess
demo_kubeconfig viewer
# Kubernetes dates to the second, and the window must start after that.
sleep 2

step "starting the collector at the end of the audit log"
"$BIN" collect --db "$DB" --cluster "$CLUSTER" --context "$CTX" --audit-log "$AUDIT_LOG" --metrics-listen= \
	--start=end --flush-interval=1s --poll-interval=200ms >"$WORK/collect.log" 2>&1 &
COLLECTOR=$!
for _ in $(seq 1 100); do
	! grep -q "reading audit.log from offset" "$WORK/collect.log" || break
	kill -0 "$COLLECTOR" 2>/dev/null || { cat "$WORK/collect.log" >&2; fail "the collector did not start"; }
	sleep 0.1
done

# requests are what the two are seen doing: account, verb, resource, object.
requests=(
	"excess get pods target" "excess list pods" "excess watch pods" "excess get pods/exec target" "excess create pods/exec target"
	"excess get configmaps settings" "viewer list services" "viewer get deployments.apps none"
)
step "during the window: requests"
demo_get
demo_list
demo_watch
demo_exec
sa get configmap settings >/dev/null
v() { kubectl --kubeconfig="$WORK/viewer.kubeconfig" --cache-dir="$WORK/kube-cache" "$@"; }
v get services >/dev/null
v get deployment none >/dev/null 2>&1 || true # allowed, and not there
sleep 3
kill -TERM "$COLLECTOR"
wait "$COLLECTOR"
COLLECTOR=""

# kubectl execs with get or with create, by its version.
for i in "${!requests[@]}"; do
	[[ ${requests[i]} == *pods/exec* ]] || continue
	read -r _ verb _ <<<"${requests[i]}"
	grep -q "\"verb\":\"$verb\".*serviceaccount:demo:excess.*\"subresource\":\"exec\"" "$AUDIT_LOG" || unset "requests[$i]"
done
printf '        %s\n' "${requests[@]}"

can_i() { # account, verb, resource, object; asks the API server
	local resource=${3%%/*} args=()
	[[ $3 != */* ]] || args+=(--subresource="${3#*/}")
	[[ -z ${4:-} ]] || resource+=/$4
	k auth can-i "$2" "$resource" -n demo --as "system:serviceaccount:demo:$1" "${args[@]}" 2>/dev/null || true
}

refused_by_api() {
	local r account verb resource object
	for r in "${requests[@]}"; do
		read -r account verb resource object <<<"$r"
		[[ $(can_i "$account" "$verb" "$resource" "$object") == yes ]] || echo "$account $verb $resource"
	done | sort
}

refused_by_check() { # json
	jq -r '.refused[] | "\(.subject.name) \(.verb) \(.resource)\(if .apiGroup == "" then "" else "." + .apiGroup end)\(if .unsure then " unsure" else "" end)"' "$1" | sort ||
		echo unreadable
}

expect() { # description, got, want
	if [[ $2 == "$3" ]]; then
		printf '  PASS  %-52s %s\n' "$1" "${2//$'\n'/, }"
	else
		printf '  FAIL  %-52s got %s, want %s\n' "$1" "${2//$'\n'/, }" "${3//$'\n'/, }"
		failures=$((failures + 1))
	fi
}

run_check() { # out, flags; prints the exit code
	local out=$1 code=0
	shift
	"$BIN" check --cluster "$CLUSTER" --format json --out "$out" "$@" 2>>"$WORK/check.log" || code=$?
	echo "$code"
}

expect "refused before any change" "$(refused_by_api)" ""

# change <name> <how many it refuses> compares the two for the RBAC in
# $WORK/<name>, and puts the base back.
change() {
	local dir=$WORK/$1 code want
	step "change: $1"
	code=$(run_check "$dir.json" --db "$DB" --context "$CTX" --after "$dir" --deleted "$WORK/base")
	k get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields >"$WORK/rbac.yaml"
	expect "exit code from a file and a copy" "$(run_check "$dir.file.json" --db "$WORK/copy.db" --snapshot-file "$WORK/rbac.yaml" --after "$dir" --deleted "$WORK/base")" "$code"
	expect "refused, from a file and a copy" "$(refused_by_check "$dir.file.json")" "$(refused_by_check "$dir.json")"

	for f in "$WORK"/base/*.yaml; do [[ -e $dir/${f##*/} ]] || k delete -f "$f" >/dev/null; done
	k apply -f "$dir" >/dev/null
	sleep 3 # for the aggregation controller and the authorizer's cache
	want=$(refused_by_api)
	expect "refused, as the API server does" "$(refused_by_check "$dir.json")" "$want"
	expect "how many" "$(grep -c . <<<"$want" || true)" "$2"
	expect "exit code" "$code" "$((${2} > 0))"
	k apply -f "$WORK/base" >/dev/null
	sleep 3
	expect "refused with the base back" "$(refused_by_api)" ""
}

copy_base() { cp -R "$WORK/base" "$WORK/$1"; }

"$BIN" copy --from "$DB" --to "$WORK/copy.db" --cluster "$CLUSTER" 2>>"$WORK/check.log"

copy_base same
change same 0

copy_base wildcard-narrowed
sed -i 's/verbs: \["\*"\]/verbs: [get, list, watch]/; s/\[settings, spare\]/[settings]/' "$WORK/wildcard-narrowed/role.yaml"
change wildcard-narrowed 0

copy_base verbs-taken-away
sed -i 's/verbs: \["\*"\]/verbs: [get, create]/' "$WORK/verbs-taken-away/role.yaml"
change verbs-taken-away 2

copy_base another-name
sed -i 's/\[settings, spare\]/[spare]/' "$WORK/another-name/role.yaml"
change another-name 1

copy_base aggregated-child
sed -i '/deployments/d' "$WORK/aggregated-child/view-core.yaml"
change aggregated-child 1

copy_base binding-deleted
rm "$WORK/binding-deleted/view.yaml"
change binding-deleted 2

step "the markdown of verbs-taken-away"
"$BIN" check --db "$WORK/copy.db" --cluster "$CLUSTER" --snapshot-file "$WORK/rbac.yaml" --after "$WORK/verbs-taken-away" --format markdown | sed 's/^/        /' || true

if [[ $failures -ne 0 ]]; then
	echo "e2e-check: $failures check(s) failed"
	exit 1
fi
echo "e2e-check: PASS"
