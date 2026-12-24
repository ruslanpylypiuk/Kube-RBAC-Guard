#!/usr/bin/env bash
# A rule added to an old role, or a subject added to an old binding, while the
# log is read never reads Unused: nobody had the whole window to use it. What
# the role and the binding granted before reads as if nothing had changed. The
# script creates the kind cluster krg-ruleadded and deletes it. About three
# minutes.
#
# 1. Before any collector starts it creates roles of one rule, each with a
#    binding to a ServiceAccount of its name. undated is applied client-side
#    and then server-side, so that Kubernetes no longer dates its rules, and
#    setback server-side alone.
# 2. A collector follows the log and reads the RBAC every 5s. The role grows
#    gets a second rule, wide a second rule of "*" on "*", the binding joined a
#    second ServiceAccount, late. relabelled is applied with another label, as
#    a Helm upgrade does, and narrowed without one of its two verbs. Nobody
#    makes a request with any of it.
# 3. The collector stops for 40s, longer than the 17.5s its history allows
#    between two reads. setback gets a label server-side, 20s later a rule by
#    kubectl apply, and then the same file server-side, which leaves the time of
#    the label on its rules. The collector starts again.
# 4. What was added must read Unobservable with its reason, and everything else
#    Unused, but undated. mcp --idle starts the window between the label and the
#    rule of setback, where the time that Kubernetes gives says the rule is old.
#    The report from stored RBAC equals the live one. A file goes by the times
#    of its objects alone, and without them nothing reads Unused.
#
# BIN=<binary> runs another build. One that reads no history doubts all of a
# changed role or binding, and reads the rule of setback Unused.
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
TWO_VERBS='{apiGroups: [""], resources: [pods], verbs: [get, list]}'
ALL='{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}'
SECRETS='{apiGroups: [""], resources: [secrets], verbs: [list]}'

role() { # Role or ClusterRole, name, rules, version label
	cat <<YAML
apiVersion: rbac.authorization.k8s.io/v1
kind: $1
metadata: {name: $2, namespace: ruleadded, labels: {app: ruleadded, version: "${4:-1}"}}
rules: [$3]
YAML
}

bound() { # Role or ClusterRole, name, rules: the role and its binding
	role "$1" "$2" "${3:-$PODS}"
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
for name in control grows joined relabelled undated wide; do bound Role "$name" | k apply -f - >/dev/null; done
bound Role narrowed "$TWO_VERBS" | k apply -f - >/dev/null
bound Role setback | k apply --server-side -f - >/dev/null
for name in control grows joined; do bound ClusterRole "krg-$name" | k apply -f - >/dev/null; done
role Role undated "$PODS" | k apply --server-side -f - >/dev/null
# Kubernetes dates to the second, and the window must start after that.
sleep 2

COLLECT=("$BIN" collect --db "$DB" --cluster "$CLUSTER" --context "$CTX" --audit-log "$AUDIT_LOG" --metrics-listen= --publish-snapshot)
follow() { # starts the collector from its cursor, or else from the end of the log
	local from
	from=$(grep -c "reading audit.log from offset" "$WORK/collect.log" 2>/dev/null || true)
	"${COLLECT[@]}" --start=end --flush-interval=1s --poll-interval=200ms --snapshot-refresh=5s >>"$WORK/collect.log" 2>&1 &
	COLLECTOR=$!
	for _ in $(seq 1 100); do
		[[ $(grep -c "reading audit.log from offset" "$WORK/collect.log") -gt ${from:-0} ]] && return
		kill -0 "$COLLECTOR" 2>/dev/null || break
		sleep 0.1
	done
	cat "$WORK/collect.log" >&2
	fail "the collector did not start"
}
stop() {
	kill -TERM "$COLLECTOR"
	wait "$COLLECTOR"
	COLLECTOR=""
}

step "starting the collector at the end of the audit log"
follow
sleep 10

step "during the window: a rule for grows and wide, a ServiceAccount for joined, a label, a verb less"
k -n ruleadded patch role grows --type=json \
	-p '[{"op": "add", "path": "/rules/-", "value": {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}}]' >/dev/null
role ClusterRole krg-grows "$PODS, $SECRETS" | k apply -f - >/dev/null
late='[{"op": "add", "path": "/subjects/-", "value": {"kind": "ServiceAccount", "name": "late", "namespace": "ruleadded"}}]'
k -n ruleadded patch rolebinding joined --type=json -p "$late" >/dev/null
k patch clusterrolebinding krg-joined --type=json -p "$late" >/dev/null
role Role relabelled "$PODS" 2 | k apply -f - >/dev/null
role Role narrowed "$PODS" | k apply -f - >/dev/null
role Role wide "$PODS, $ALL" | k apply -f - >/dev/null
sleep 11

step "no collector for 40s: setback gets a label, a rule, and the time of the label back"
stop
sleep 5
role Role setback "$PODS" 2 | k apply --server-side -f - >/dev/null
labelled=$(date +%s)
sleep 20
role Role setback "$PODS, $SECRETS" 2 | k apply -f - >/dev/null 2>&1
role Role setback "$PODS, $SECRETS" 2 | k apply --server-side -f - >/dev/null
sleep 15
follow
sleep 6

step "stopping the collector, then draining from its cursor"
stop
"${COLLECT[@]}" --follow=false >>"$WORK/collect.log" 2>&1
report() { # out, flags
	"$BIN" report --db "$DB" --cluster "$CLUSTER" --format json --out "$@"
}
report "$WORK/live.json" --context "$CTX"
report "$WORK/stored.json" --rbac stored
kinds=roles,clusterroles,rolebindings,clusterrolebindings
k get "$kinds" -A -o yaml --show-managed-fields >"$WORK/rbac.yaml"
k get "$kinds" -A -o yaml >"$WORK/undated.yaml"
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

expect() { # grant, verdict, part of the reason, in $GRANTS
	local got why
	got=$(awk -F'\t' -v g="$1" '$1 == g {print $2}' "$GRANTS")
	why=$(awk -F'\t' -v g="$1" '$1 == g {print $3}' "$GRANTS")
	check "$1" "$got" "$2"
	[[ -z $why ]] || echo "        $why"
	[[ $got != "$2" || $why == *"$3"* ]] || check "    its reason names" "$why" "$3"
}

step "checking the live report"
GRANTS=$WORK/live.tsv
grants "$WORK/live.json" >"$GRANTS"
for kind in Role ClusterRole; do
	name=$([[ $kind == Role ]] || echo krg-)
	in=$([[ $kind == Role ]] && echo ruleadded/ || true)
	expect "${kind}Binding ${name}control: ${name}control rule 0" Unused ""
	expect "${kind}Binding ${name}grows: ${name}grows rule 0" Unused ""
	expect "${kind}Binding ${name}grows: ${name}grows rule 1" Unobservable "list secrets was first read in $kind $in${name}grows at"
	expect "${kind}Binding ${name}joined: ${name}joined rule 0" Unused ""
	expect "${kind}Binding ${name}joined: late rule 0" Unobservable "ServiceAccount ruleadded/late was first read in ${kind}Binding $in${name}joined at"
done
expect "RoleBinding relabelled: relabelled rule 0" Unused ""
expect "RoleBinding narrowed: narrowed rule 0" Unused ""
expect "RoleBinding wide: wide rule 0" Unused ""
expect "RoleBinding wide: wide rule 1" Unobservable "* *.* was first read in Role ruleadded/wide at"
expect "RoleBinding undated: undated rule 0" Unobservable "Role ruleadded/undated"
dangers() { # list; prints how many of its rows name the "*" of wide
	jq --arg list "$1" '[.risks[$list][] | select(.subject.name == "wide" and any(.permissions[]; .verb == "*"))] | length' "$WORK/live.json"
}
check "the * of wide in Review, Narrow, Remove" "$(dangers review) $(dangers narrow) $(dangers remove)" "1 0 0"
check "stored RBAC gives the live report" \
	"$("$ROOT/hack/lib/report-eq.sh" "$WORK/stored.json" "$WORK/live.json" >"$WORK/stored.diff" && echo yes || echo no)" yes
check "its confidence ends with the stretch without a read" \
	"$(jq '.dating.weak > 0 and .dating.unbroken.at > .dating.from.at and (.confidence[-1] | contains("a stretch that ended at"))' "$WORK/live.json")" true
jq -r '"        " + (.confidence[-1] // "")' "$WORK/live.json"

step "checking the role generate writes for grows"
"$BIN" generate --db "$DB" --cluster "$CLUSTER" --rbac stored --subject ServiceAccount:ruleadded/grows >"$WORK/grows.yaml" 2>"$WORK/grows.log"
check "its rules" "$(sed -n '/^rules:/,/^---/p' "$WORK/grows.yaml" | grep -v '^ *#' | tr -d ' \n')" 'rules:-apiGroups:[""]resources:["secrets"]verbs:["list"]---'
check "the reason beside the new rule" "$(grep -c '^ *# Unobservable: list secrets was first read in Role ruleadded/grows at' "$WORK/grows.yaml" || true)" 1
check "it drops the unused rule" "$(grep -c 'Role ruleadded/grows rule 0: get pods$' "$WORK/grows.yaml" || true)" 1

# mcp_ask <idle> <tool> <arguments> prints a tool's structured answer about
# the last idle of the window.
mcp_ask() {
	local answer pid
	coproc SERVER { "$BIN" mcp --db "$DB" --cluster "$CLUSTER" --rbac stored --idle "$1" 2>>"$WORK/mcp.log"; }
	pid=$SERVER_PID
	echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}' >&"${SERVER[1]}"
	read -r -t 30 _ <&"${SERVER[0]}"
	echo '{"jsonrpc":"2.0","method":"notifications/initialized"}' >&"${SERVER[1]}"
	echo '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"'"$2"'","arguments":'"$3"'}}' >&"${SERVER[1]}"
	read -r -t 30 answer <&"${SERVER[0]}"
	eval "exec ${SERVER[1]}>&-"
	wait "$pid"
	jq -e .result.structuredContent <<<"$answer"
}

step "checking a window that starts between the label and the rule of setback"
own=$(k -n ruleadded get role setback -o json --show-managed-fields | jq '[.metadata.managedFields[] | select(.fieldsV1["f:rules"]) | .time | fromdate] | max')
check "Kubernetes dates its rules to the label" "$((own >= labelled - 3 && own <= labelled))" 1
idle=$(($(jq '.window.end | sub("\\.[0-9]+"; "") | fromdate' "$WORK/live.json") - labelled - 10))s
for who in setback control; do
	mcp_ask "$idle" explain_subject "{\"subject\": \"ServiceAccount:ruleadded/$who\"}" >"$WORK/mcp-$who.json"
done
GRANTS=$WORK/idle.tsv
jq -r '.grants[] | ["\(.binding.name) rule \(.ruleIndex)", .verdict, .reason // ""] | @tsv' "$WORK"/mcp-{setback,control}.json >"$GRANTS"
expect "setback rule 1" Unobservable "Role ruleadded/setback changed while no collector read this cluster's RBAC, and was read again at"
expect "control rule 0" Unused ""

step "checking the reports from files"
GRANTS=$WORK/file.tsv
grants "$WORK/file.json" >"$GRANTS"
check "a file with managedFields: unused grants" "$(awk -F'\t' '$2 == "Unused" {printf "%s;", $1}' "$GRANTS")" \
	"ClusterRoleBinding krg-control: krg-control rule 0;RoleBinding control: control rule 0;"
check "a file without them: unused grants" "$(jq '.summary.unused' "$WORK/undated.json")" 0

if [[ $failures -ne 0 ]]; then
	echo "e2e-rule-added: $failures check(s) failed"
	exit 1
fi
echo "e2e-rule-added: PASS"
