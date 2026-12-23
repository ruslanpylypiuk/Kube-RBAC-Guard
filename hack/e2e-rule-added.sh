#!/usr/bin/env bash
# A rule added to an old role, or a subject added to an old binding, while the
# log is read never reads Unused: nobody had the whole window to use it. With
# --idle a role is judged again once the change is older than that. The script
# creates the kind cluster krg-ruleadded and deletes it. About three minutes.
#
# 1. Before any collector starts it creates five roles of one rule, each with a
#    binding to a ServiceAccount of its name: control, grows, joined,
#    relabelled, and undated, which is applied client-side and then
#    server-side, so that Kubernetes no longer dates its rules. The first three
#    also exist as a ClusterRole with a ClusterRoleBinding.
# 2. While a collector follows the log, the role relabelled gets a label. 40
#    seconds later the role grows gets a second rule and the binding joined a
#    second ServiceAccount, late. Nobody makes a request with any of it.
# 3. control must read Unused and the rest Unobservable, each with its reason.
#    The report from stored RBAC equals the live one, and a file written with
#    --show-managed-fields gives the same verdicts. From a file without them
#    nothing reads Unused.
# 4. With --idle 30s relabelled reads Unused and grows still Unobservable, and
#    generate drops the rule of relabelled, whose binding it keeps without the
#    flag.
#
# BIN=<binary> runs another build: release 0.3.0 reads all of it Unused, and
# has no --idle, so it stops there.
set -euo pipefail

CLUSTER=krg-ruleadded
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
		echo "e2e-rule-added: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

fail() {
	echo "e2e-rule-added: $*" >&2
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

PODS='{apiGroups: [""], resources: [pods], verbs: [get]}'
SECRETS='{apiGroups: [""], resources: [secrets], verbs: [list]}'

role() { # Role or ClusterRole, name, rules
	cat <<YAML
apiVersion: rbac.authorization.k8s.io/v1
kind: $1
metadata: {name: $2, namespace: ruleadded, labels: {app: ruleadded}}
rules: [$3]
YAML
}

bound() { # Role or ClusterRole, name: the role and its binding
	role "$1" "$2" "$PODS"
	cat <<YAML
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ${1}Binding
metadata: {name: $2, namespace: ruleadded}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: $1, name: $2}
subjects: [{kind: ServiceAccount, name: $2, namespace: ruleadded}]
YAML
}

step "before the window: roles of one rule, each bound to a ServiceAccount of its name"
k create namespace ruleadded >/dev/null
for name in control grows joined relabelled undated; do bound Role "$name" | k apply -f - >/dev/null; done
for name in control grows joined; do bound ClusterRole "krg-$name" | k apply -f - >/dev/null; done
role Role undated "$PODS" | k apply --server-side -f - >/dev/null
# Kubernetes dates to the second, and the window must start after that.
sleep 2

step "starting the collector at the end of the audit log"
COLLECT=("$BIN" collect --db "$DB" --cluster "$CLUSTER" --context "$CTX" --audit-log "$AUDIT_LOG" --metrics-listen= --publish-snapshot)
"${COLLECT[@]}" --start=end --flush-interval=1s --poll-interval=200ms >"$WORK/collect.log" 2>&1 &
COLLECTOR=$!
for _ in $(seq 1 100); do
	grep -q "reading audit.log from offset" "$WORK/collect.log" && break
	kill -0 "$COLLECTOR" 2>/dev/null || { cat "$WORK/collect.log" >&2; fail "the collector did not start"; }
	sleep 0.1
done
sleep 10

step "during the window: a label for relabelled"
k -n ruleadded label role relabelled helm.sh/chart=demo-1.1.0 >/dev/null
sleep 40

step "40 seconds later: a second rule for grows, a second ServiceAccount for joined"
k -n ruleadded patch role grows --type=json \
	-p '[{"op": "add", "path": "/rules/-", "value": {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}}]' >/dev/null
role ClusterRole krg-grows "$PODS, $SECRETS" | k apply -f - >/dev/null
late='[{"op": "add", "path": "/subjects/-", "value": {"kind": "ServiceAccount", "name": "late", "namespace": "ruleadded"}}]'
k -n ruleadded patch rolebinding joined --type=json -p "$late" >/dev/null
k patch clusterrolebinding krg-joined --type=json -p "$late" >/dev/null
sleep 10

step "stopping the collector, then draining from its cursor"
kill -TERM "$COLLECTOR"
wait "$COLLECTOR"
COLLECTOR=""
"${COLLECT[@]}" --follow=false >>"$WORK/collect.log" 2>&1
report() { # out, flags
	"$BIN" report --db "$DB" --cluster "$CLUSTER" --format json --out "$@"
}
plan() { # out, flags
	"$BIN" generate --db "$DB" --cluster "$CLUSTER" --context "$CTX" --subject ServiceAccount:ruleadded/relabelled --format json --out "$@"
}
kinds=roles,clusterroles,rolebindings,clusterrolebindings
k get "$kinds" -A -o yaml --show-managed-fields >"$WORK/rbac.yaml"
k get "$kinds" -A -o yaml >"$WORK/undated.yaml"
report "$WORK/live.json" --context "$CTX"
report "$WORK/stored.json" --rbac stored
report "$WORK/file.json" --snapshot-file "$WORK/rbac.yaml"
report "$WORK/undated.json" --snapshot-file "$WORK/undated.yaml"

# grants prints "binding: ServiceAccount rule N", its verdict and its reason,
# tab separated, for every grant of the scenario in a report.
grants() { # report
	jq -r '.subjects[] | select(.subject.namespace == "ruleadded") | .subject.name as $who | .bindings[] | .binding as $b | .rules[]
		| ["\($b.kind) \($b.name): \($who) rule \(.ruleIndex)", .verdict, .reason // ""] | @tsv' "$1" | sort
}

check() { # description, got, want
	if [[ $2 == "$3" ]]; then
		printf '  PASS  %-48s %s\n' "$1" "$2"
	else
		printf '  FAIL  %-48s got %s, want %s\n' "$1" "$2" "$3"
		failures=$((failures + 1))
	fi
}

step "checking the live report"
grants "$WORK/live.json" >"$WORK/live.tsv"
expect() { # grant, verdict, part of the reason, report: live by default
	local got why grants=$WORK/${4:-live}.tsv
	got=$(awk -F'\t' -v g="$1" '$1 == g {print $2}' "$grants")
	why=$(awk -F'\t' -v g="$1" '$1 == g {print $3}' "$grants")
	check "$1" "$got" "$2"
	[[ -z $why ]] || echo "        $why"
	[[ $got != "$2" || $why == *"$3"* ]] || check "    its reason names" "$why" "$3"
}
for kind in Role ClusterRole; do
	name=$([[ $kind == Role ]] || echo krg-)
	expect "${kind}Binding ${name}control: ${name}control rule 0" Unused ""
	for rule in 0 1; do
		expect "${kind}Binding ${name}grows: ${name}grows rule $rule" Unobservable "$kind $([[ $kind == Role ]] && echo ruleadded/)${name}grows last changed at"
	done
	for who in "${name}joined" late; do
		expect "${kind}Binding ${name}joined: $who rule 0" Unobservable "${kind}Binding $([[ $kind == Role ]] && echo ruleadded/)${name}joined last changed at"
	done
done
expect "RoleBinding undated: undated rule 0" Unobservable "Role ruleadded/undated"
expect "RoleBinding relabelled: relabelled rule 0" Unobservable "Role ruleadded/relabelled last changed at"

step "checking the reports from stored RBAC and from files"
check "stored RBAC gives the live report" \
	"$("$ROOT/hack/lib/report-eq.sh" "$WORK/stored.json" "$WORK/live.json" >"$WORK/stored.diff" && echo yes || echo no)" yes
check "a file with managedFields, differing grants" "$(diff <(jq -c '.subjects' "$WORK/file.json") <(jq -c '.subjects' "$WORK/live.json") | grep -c '^>' || true)" 0
check "a file without managedFields, unused grants" "$(jq '.summary.unused' "$WORK/undated.json")" 0

step "checking the last 30 seconds alone"
report "$WORK/idle.json" --context "$CTX" --idle 30s
grants "$WORK/idle.json" >"$WORK/idle.tsv"
expect "RoleBinding relabelled: relabelled rule 0" Unused "" idle
expect "RoleBinding control: control rule 0" Unused "" idle
for rule in 0 1; do
	expect "RoleBinding grows: grows rule $rule" Unobservable "Role ruleadded/grows last changed at" idle
done
expect "RoleBinding undated: undated rule 0" Unobservable "Role ruleadded/undated" idle
lines='[.idleSeconds, ([.confidence[] | select(contains("pass --idle"))] | length)] | tostring'
check "threshold and lines that name --idle, without it" "$(jq -r "$lines" "$WORK/live.json")" "[null,1]"
check "the same, with it" "$(jq -r "$lines" "$WORK/idle.json")" "[30,0]"
plan "$WORK/plan.json"
plan "$WORK/plan-idle.json" --idle 30s
changes='.plans[0] | "drops \(.dropped | length), leaves \([.leave[].binding.name]), keeps \([.keep[].binding.name])"'
check "generate" "$(jq -r "$changes" "$WORK/plan.json")" 'drops 0, leaves [], keeps ["relabelled"]'
check "generate --idle 30s" "$(jq -r "$changes" "$WORK/plan-idle.json")" 'drops 1, leaves ["relabelled"], keeps []'

if [[ $failures -ne 0 ]]; then
	echo "e2e-rule-added: $failures check(s) failed"
	exit 1
fi
echo "e2e-rule-added: PASS"
