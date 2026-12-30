#!/usr/bin/env bash
# An audit policy that leaves requests out, on a live cluster. The script
# creates the kind cluster krg-policy, or $CLUSTER, and deletes it. About a
# minute.
#
# 1. The API server does not log get secrets of demo/excess, and logs the rest.
# 2. demo/excess reads a Secret, among its other requests, and demo/reader
#    lists Secrets and holds a get secrets it does not use.
# 3. One stretch of the log is collected twice, with the policy and without.
#    Without it, get secrets of demo/excess reads Unused, which is false. With
#    it, given to collect or to report, that reads Unobservable, and the
#    verdict of every other permission in the cluster is the same.
set -euo pipefail

CLUSTER=${CLUSTER:-krg-policy}
CTX=kind-$CLUSTER
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
WORK=$(mktemp -d)
AUDIT_LOG=$WORK/.kind-audit/audit.log
POLICY=$WORK/hack/kind/audit-policy.yaml
CREATED=""
failures=0
# The cluster's context stays out of the caller's kubeconfig.
export KUBECONFIG=$WORK/kubeconfig
# shellcheck source=lib/demo.sh
source "$ROOT/hack/lib/demo.sh"

cleanup() {
	status=$?
	[[ -z $CREATED ]] || kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-policy: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

fail() {
	echo "e2e-policy: $*" >&2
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
- {level: None, users: ["system:serviceaccount:demo:excess"], verbs: [get], resources: [{group: "", resources: [secrets]}]}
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

demo_setup
k -n demo create secret generic settings --from-literal=a=b >/dev/null
k -n demo create serviceaccount reader >/dev/null
k -n demo create role reader --verb=get,list --resource=secrets >/dev/null
k -n demo create rolebinding reader --role=reader --serviceaccount=demo:reader >/dev/null
demo_kubeconfig excess
demo_kubeconfig reader
# Kubernetes dates to the second, and the window must start after that.
sleep 2
before=$(stat -c %s "$AUDIT_LOG")

step "the requests of demo/excess and demo/reader"
for _ in 1 2 3; do sa get secret settings >/dev/null; done
demo_get
demo_list
demo_watch
demo_exec
demo_apply
kubectl --kubeconfig="$WORK/reader.kubeconfig" --cache-dir="$WORK/kube-cache" get secrets >/dev/null
sleep 2
tail -c +$((before + 1)) "$AUDIT_LOG" | sed '$!b;/}$/!d' >"$WORK/stretch.log"

expect() { # description, got, want
	if [[ $2 == "$3" ]]; then
		printf '  PASS  %-52s %s\n' "$1" "${2//$'\n'/, }"
	else
		printf '  FAIL  %-52s got %s, want %s\n' "$1" "${2//$'\n'/, }" "${3//$'\n'/, }"
		failures=$((failures + 1))
	fi
}
logged() { # account, verb, resource; how many of its requests the log has
	jq -r --arg user "system:serviceaccount:demo:$1" --arg verb "$2" --arg resource "$3" \
		'select(.user.username == $user and .verb == $verb and .objectRef.resource == $resource and .stage == "ResponseComplete") | .auditID' "$WORK/stretch.log" | wc -l
}
step "what the log has of them"
expect "3 times get secrets of demo/excess" "$(logged excess get secrets)" 0
expect "list secrets of demo/reader" "$(logged reader list secrets)" 1

collect() { # database, flags
	local db=$1
	shift
	"$BIN" collect --db "$db" --cluster "$CLUSTER" --context "$CTX" --audit-log "$WORK/stretch.log" --follow=false --metrics-listen= "$@" >>"$WORK/collect.log" 2>&1 ||
		{ cat "$WORK/collect.log" >&2; fail "collect failed"; }
}
report() { # name, flags
	local name=$1
	shift
	"$BIN" report --cluster "$CLUSTER" --snapshot-file "$WORK/rbac.yaml" --include-system --format json --out "$WORK/$name.json" "$@"
	jq -r '.subjects[] | "\(.subject.kind):\(.subject.namespace // "")/\(.subject.name)" as $s | .bindings[] | "\(.binding.kind) \(.binding.namespace // "")/\(.binding.name)" as $b
		| .rules[] | .ruleIndex as $i | .permissions[] | "\($s) \($b) rule \($i): \(.verb) \(.resource // .nonResourceURL)\(if .apiGroup == "" then "" else "." + .apiGroup end) = \(.verdict)"' \
		"$WORK/$name.json" | sort >"$WORK/$name.txt"
}
step "one stretch of the log, collected with the policy and without"
collect "$WORK/plain.db"
collect "$WORK/policy.db" --audit-policy-file "$POLICY"
k get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields >"$WORK/rbac.yaml"
report without --db "$WORK/plain.db"
report given --db "$WORK/plain.db" --audit-policy-file "$POLICY"
report stored --db "$WORK/policy.db"

held="ServiceAccount:demo/excess RoleBinding demo/excess rule 1: get secrets"
changed() { diff "$WORK/without.txt" "$1" | grep '^[<>]' || true; }
want="< $held = Unused
> $held = Unobservable"
expect "changed by the policy, given to report" "$(changed "$WORK/given.txt")" "$want"
expect "changed by the policy, given to collect" "$(changed "$WORK/stored.txt")" "$want"
expect "verdicts that are the same" "$(comm -12 "$WORK/without.txt" "$WORK/stored.txt" | wc -l)" "$(($(wc -l <"$WORK/without.txt") - 1))"
expect "get secrets of demo/reader" "$(grep "demo/reader .*: get secrets" "$WORK/stored.txt" | sed 's/.* = //')" Unused
expect "its reason" "$(jq -r '.subjects[] | select(.subject.name == "excess") | .bindings[].rules[].permissions[] | select(.resource == "secrets") | .reason' "$WORK/stored.json")" \
	"the audit policy may keep get on secrets out of the log: rules[0] has level None"
tally() { sed 's/.* = //' "$WORK/$1.txt" | sort | uniq -c | tr -s ' \n' ' '; }
echo "        verdicts without the policy: $(tally without)"
echo "        verdicts with it:            $(tally stored)"

step "what is proposed for demo/excess"
for name in plain policy; do
	"$BIN" generate --db "$WORK/$name.db" --cluster "$CLUSTER" --snapshot-file "$WORK/rbac.yaml" --subject ServiceAccount:demo/excess >"$WORK/$name.yaml"
done
expect "without the policy, roles that keep get secrets" "$(grep -c 'resources: \["secrets"\]' "$WORK/plain.yaml" || true)" 0
expect "with it" "$(grep -c 'resources: \["secrets"\]' "$WORK/policy.yaml" || true)" 1

if [[ $failures -ne 0 ]]; then
	echo "e2e-policy: $failures check(s) failed"
	exit 1
fi
echo "e2e-policy: PASS"
