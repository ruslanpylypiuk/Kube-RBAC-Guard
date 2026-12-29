#!/usr/bin/env bash
# What a binding gives a ServiceAccount that was created after it never reads
# Unused while the creation is inside the window: nobody had the whole window to
# use it. The script creates the kind cluster krg-births, or $CLUSTER, and
# deletes it. About two minutes.
#
# 1. Before any collector starts it creates bindings to ServiceAccounts that do
#    not exist yet, one of them by its username, and to some that do.
# 2. A collector follows the log. ServiceAccounts are created by kubectl create,
#    by a server-side apply, with their namespace, and a second time after a
#    delete. Of the old ones, busy gets 20 tokens, labelled a label and relabelled
#    one by a server-side apply. absent is created as a dry run only, by a create
#    and by an apply. meanwhile is created while the collector is stopped, which
#    then reads on from its cursor.
# 3. What the new ones hold must read Unobservable, with the time of the creation
#    that Kubernetes gives, and everything else Unused. The report from stored
#    RBAC, the one from a file and the one from a copy of the database say the
#    same. generate keeps the binding of a new one.
# 4. With --idle shorter than their age the new ones are judged again.
#
# BIN=<binary> runs another build. One that keeps no births reads every grant
# Unused.
set -euo pipefail

CLUSTER=${CLUSTER:-krg-births}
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
		echo "e2e-births: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

fail() {
	echo "e2e-births: $*" >&2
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

b() { k -n births "$@"; }
account() { # name, team label
	printf 'apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: %s, namespace: births, labels: {team: "%s"}}\n' "$1" "${2:-a}"
}
new=(created applied remade meanwhile)
old=(busy labelled relabelled)

step "before the window: bindings to ServiceAccounts that exist, and to some that do not"
k create namespace births >/dev/null
b create role reads --verb=get --resource=pods >/dev/null
for name in "${old[@]}" remade; do b create serviceaccount "$name" >/dev/null; done
for name in "${old[@]}" "${new[@]}" absent; do b create rolebinding "$name" --role=reads --serviceaccount="births:$name" >/dev/null; done
b create rolebinding named --role=reads --user=system:serviceaccount:births:created >/dev/null
b create rolebinding namespaced --role=reads --serviceaccount=births-new:default >/dev/null
k create clusterrole krg-births --verb=get --resource=nodes >/dev/null
k create clusterrolebinding krg-births --clusterrole=krg-births --serviceaccount=births:created >/dev/null
# Kubernetes dates to the second, and the window must start after that.
sleep 2

COLLECT=("$BIN" collect --db "$DB" --cluster "$CLUSTER" --context "$CTX" --audit-log "$AUDIT_LOG" --metrics-listen= --publish-snapshot)
step "starting the collector at the end of the audit log"
"${COLLECT[@]}" --start=end --flush-interval=1s --poll-interval=200ms --snapshot-refresh=5s >"$WORK/collect.log" 2>&1 &
COLLECTOR=$!
for _ in $(seq 1 100); do
	! grep -q "reading audit.log from offset" "$WORK/collect.log" || break
	kill -0 "$COLLECTOR" 2>/dev/null || { cat "$WORK/collect.log" >&2; fail "the collector did not start"; }
	sleep 0.1
done
sleep 12

step "during the window: new ServiceAccounts, tokens and labels of old ones, dry runs"
b create serviceaccount created >/dev/null
account applied | k apply --server-side -f - >/dev/null
k create namespace births-new >/dev/null
b delete serviceaccount remade >/dev/null
b create serviceaccount remade >/dev/null
b label serviceaccount labelled team=b >/dev/null
account relabelled b | k apply --server-side -f - >/dev/null
b create serviceaccount absent --dry-run=server >/dev/null
account absent | k apply --server-side --dry-run=server -f - >/dev/null
for _ in $(seq 1 20); do b create token busy >/dev/null; done
sleep 3
kill -TERM "$COLLECTOR"
wait "$COLLECTOR"
COLLECTOR=""
b create serviceaccount meanwhile >/dev/null
sleep 5
b label serviceaccount busy team=b >/dev/null
sleep 1
"${COLLECT[@]}" --follow=false >>"$WORK/collect.log" 2>&1

report() { # out, flags
	"$BIN" report --db "$DB" --cluster "$CLUSTER" --format json --out "$@"
}
report "$WORK/live.json" --context "$CTX"
report "$WORK/stored.json" --rbac stored
k get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields >"$WORK/rbac.yaml"
report "$WORK/file.json" --snapshot-file "$WORK/rbac.yaml"
"$BIN" copy --from "$DB" --to "$WORK/copy.db" --cluster "$CLUSTER" 2>>"$WORK/collect.log"
"$BIN" report --db "$WORK/copy.db" --cluster "$CLUSTER" --context "$CTX" --format json --out "$WORK/copy.json"

# grants prints "binding: subject", its verdict and its reason, tab separated,
# for every grant of the scenario in a report.
grants() { # report
	jq -r '.subjects[] | .subject.name as $who | .bindings[] | select(.binding.namespace == "births" or .binding.name == "krg-births")
		| .binding as $b | .rules[] | ["\($b.kind) \($b.name): \($who)", .verdict, .reason // ""] | @tsv' "$1" | sort
}

check() { # description, got, want
	if [[ $2 == "$3" ]]; then
		printf '  PASS  %-56s %s\n' "$1" "$2"
	else
		printf '  FAIL  %-56s got %s, want %s\n' "$1" "$2" "$3"
		failures=$((failures + 1))
	fi
}

of() { # grant, column; prints it from $GRANTS
	awk -F'\t' -v g="$1" -v c="$2" '$1 == g {print $c}' "$GRANTS"
}

young() { # grant, namespace, ServiceAccount
	local why made read
	why=$(of "$1" 3)
	check "$1" "$(of "$1" 2)" Unobservable
	echo "        $why"
	[[ $why == *"ServiceAccount $2/$3 was created at "* ]] || { check "    its reason names" "$why" "ServiceAccount $2/$3 was created at"; return 0; }
	# The event is written after the object is stored, in the same second or the next.
	made=$(date -d "$(k -n "$2" get serviceaccount "$3" -o jsonpath='{.metadata.creationTimestamp}')" +%s)
	read=$(sed -E 's/.* was created at ([^ ,]+),.*/\1/' <<<"$why")
	read=$(date -d "$read" +%s)
	check "    seconds after the time Kubernetes gives, 0 or 1" "$((read - made == 0 || read - made == 1))" 1
}

step "checking the live report"
check "tokens of busy in the log" "$(grep -c '"verb":"create".*"resource":"serviceaccounts","namespace":"births","name":"busy".*"subresource":"token"' "$AUDIT_LOG")" 20
GRANTS=$WORK/live.tsv
grants "$WORK/live.json" >"$GRANTS"
for name in "${new[@]}"; do young "RoleBinding $name: $name" births "$name"; done
young "RoleBinding named: system:serviceaccount:births:created" births created
young "RoleBinding namespaced: default" births-new default
young "ClusterRoleBinding krg-births: created" births created
for name in "${old[@]}" absent; do check "RoleBinding $name: $name" "$(of "RoleBinding $name: $name" 2)" Unused; done
check "grants of new ServiceAccounts among the removals" \
	"$(jq '[.removableBindings[] | select(.binding.namespace == "births" and (.binding.name | IN("busy", "labelled", "relabelled", "absent") | not))] | length' "$WORK/live.json")" 0

step "checking the other ways to report"
for other in stored copy; do
	check "the report by $other gives the live one" \
		"$("$ROOT/hack/lib/report-eq.sh" "$WORK/$other.json" "$WORK/live.json" >"$WORK/$other.diff" && echo yes || echo no)" yes
done
grants "$WORK/file.json" >"$WORK/file.tsv"
check "a file gives the same verdicts and reasons" "$(cmp -s "$WORK/file.tsv" "$WORK/live.tsv" && echo yes || echo no)" yes
"$BIN" generate --db "$DB" --cluster "$CLUSTER" --context "$CTX" --subject ServiceAccount:births/created --format json --out "$WORK/plan.json"
check "generate for created" "$(jq -r '.plans[0] | "drops \(.dropped | length), keeps \([.keep[].binding.name] | sort)"' "$WORK/plan.json")" \
	'drops 0, keeps ["created","krg-births","named"]'

step "checking a threshold shorter than the age of the first ones"
report "$WORK/idle.json" --context "$CTX" --idle 3s
GRANTS=$WORK/idle.tsv
grants "$WORK/idle.json" >"$GRANTS"
check "RoleBinding created: created" "$(of "RoleBinding created: created" 2)" Unused
check "RoleBinding namespaced: default" "$(of "RoleBinding namespaced: default" 2)" Unused

if [[ $failures -ne 0 ]]; then
	echo "e2e-births: $failures check(s) failed"
	exit 1
fi
echo "e2e-births: PASS"
