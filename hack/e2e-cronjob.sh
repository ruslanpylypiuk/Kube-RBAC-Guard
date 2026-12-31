#!/usr/bin/env bash
# What a workload that did not run in the window may need does not read Unused.
# The script creates the kind cluster krg-cronjob, or $CLUSTER, and deletes it.
# About five minutes.
#
# Seven ServiceAccounts may list Services, ConfigMaps and Secrets. A pod of one
# lists Services once, at its start, and ConfigMaps from then on. None lists
# Secrets.
#
#   monthly    a CronJob that runs on the first of the month
#   suspended  a CronJob of every minute that is suspended
#   zero       a Deployment at zero replicas
#   minutely   a CronJob of every minute
#   web        a Deployment that started in the window
#   early      a Deployment that started before the window
#   nobody     has no workload
#
# 1. The first three read Unobservable, the others as they do without the
#    workloads, and early with a note. generate, check and the RBAC a collector
#    stored say the same.
# 2. A login with the chart's ClusterRole of 0.4.0 gets the report without the
#    rule, which says so. With the ClusterRole of this version it gets all, and
#    with the default one, which lists no pods, all but the note.
# 3. Once suspended is resumed, zero scaled up and early restarted, all three
#    read like web.
#
# With OLD_BIN, a binary from before the rule, its counts are printed too.
set -euo pipefail

CLUSTER=${CLUSTER:-krg-cronjob}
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
		echo "e2e-cronjob: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

fail() {
	echo "e2e-cronjob: $*" >&2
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

accounts=(early minutely monthly nobody suspended web zero)

role() { # rules; prints the Role all of them hold
	printf 'apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: lister, namespace: demo}\nrules:\n- {apiGroups: [""], resources: [%s], verbs: [list]}\n' "$1"
}

pod() { # account, loop or once; prints the spec of a pod that makes its requests
	local rest=
	[[ $2 == once ]] || rest=' while :; do sleep 5; get configmaps; done'
	cat <<YAML
{serviceAccountName: $1, restartPolicy: $([[ $2 == once ]] && echo Never || echo Always), terminationGracePeriodSeconds: 1, containers: [{name: main,
  image: $POD_IMAGE, imagePullPolicy: IfNotPresent, command: [sh, -c, 'get() { wget -q -O /dev/null --no-check-certificate
  --header "Authorization: Bearer \$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)"
  https://kubernetes.default.svc/api/v1/namespaces/demo/\$1; }; get services; get configmaps;$rest']}]}
YAML
}

deployment() { # account, replicas
	k apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1, namespace: demo}
spec:
  replicas: $2
  selector: {matchLabels: {app: $1}}
  template:
    metadata: {labels: {app: $1}}
    spec: $(pod "$1" loop | tr '\n' ' ')
YAML
}

cronjob() { # account, schedule, suspend
	k apply -f - >/dev/null <<YAML
apiVersion: batch/v1
kind: CronJob
metadata: {name: $1, namespace: demo}
spec:
  schedule: "$2"
  suspend: $3
  jobTemplate: {spec: {template: {spec: $(pod "$1" once | tr '\n' ' ')}}}
YAML
}

step "before the window: the RBAC, and the workloads but web"
k create namespace demo >/dev/null
for name in "${accounts[@]}"; do k -n demo create serviceaccount "$name" >/dev/null; done
role "services, configmaps, secrets" | k apply -f - >/dev/null
k -n demo create rolebinding lister --role=lister "${accounts[@]/#/--serviceaccount=demo:}" >/dev/null
deployment early 1
deployment zero 0
cronjob monthly "0 3 1 * *" false
cronjob suspended "* * * * *" true
cronjob minutely "* * * * *" false
k -n demo rollout status deployment/early --timeout=180s >/dev/null
# Kubernetes dates to the second, and the window must start after that.
sleep 3

step "starting the collector at the end of the audit log"
began=$(date +%s)
"$BIN" collect --db "$DB" --cluster "$CLUSTER" --context "$CTX" --audit-log "$AUDIT_LOG" --metrics-listen= \
	--start=end --flush-interval=1s --poll-interval=200ms --publish-snapshot --snapshot-refresh=5s >"$WORK/collect.log" 2>&1 &
COLLECTOR=$!
for _ in $(seq 1 100); do
	! grep -q "reading audit.log from offset" "$WORK/collect.log" || break
	kill -0 "$COLLECTOR" 2>/dev/null || { cat "$WORK/collect.log" >&2; fail "the collector did not start"; }
	sleep 0.1
done

# ran waits until a CronJob ran after a time and its pod is done.
ran() { # name, seconds since the epoch
	local last
	for _ in $(seq 1 150); do
		last=$(k -n demo get cronjob "$1" -o jsonpath='{.status.lastScheduleTime}')
		if [[ -n $last && $(date -d "$last" +%s) -ge $2 ]] && [[ -z $(k -n demo get cronjob "$1" -o jsonpath='{.status.active}') ]]; then
			return 0
		fi
		sleep 1
	done
	fail "CronJob $1 did not run"
}

step "during the window: web starts, and minutely runs"
# A pod is dated to the second as well, and web must start after the window did.
sleep 2
deployment web 1
k -n demo rollout status deployment/web --timeout=180s >/dev/null
# A window shorter than a minute is shorter than its pause.
ran minutely $((began + 65))
sleep 8

expect() { # description, got, want
	if [[ $2 == "$3" ]]; then
		printf '  PASS  %-46s %s\n' "$1" "${2//$'\n'/, }"
	else
		printf '  FAIL  %-46s got %s, want %s\n' "$1" "${2//$'\n'/, }" "${3//$'\n'/, }"
		failures=$((failures + 1))
	fi
}

report() { # out, flags
	local out=$1
	shift
	"$BIN" report --db "$DB" --cluster "$CLUSTER" --format json --out "$out" "$@" 2>>"$WORK/report.log"
}

rules() { # report, account
	jq -c --arg name "$2" '.subjects[] | select(.subject.namespace == "demo" and .subject.name == $name) | .bindings[].rules[]' "$1"
}

verdicts() { # report, account; of Services, ConfigMaps and Secrets
	rules "$1" "$2" | jq -r '[.permissions[] | {(.resource): .verdict}] | add | [.services, .configmaps, .secrets] | join(" ")'
}

why() { rules "$1" "$2" | jq -r '[.permissions[].reason // empty] | unique | join(" | ")'; }
note() { rules "$1" "$2" | jq -r '.note // ""'; }

# counts prints the permissions of every subject in the report by verdict.
counts() {
	jq -r '[.subjects[].bindings[].rules[].permissions[].verdict] | group_by(.) | map("\(.[0]) \(length)") | join(", ")' "$1"
}

step "1. the report from the API"
report "$WORK/live.json" --context "$CTX"
expect "monthly" "$(verdicts "$WORK/live.json" monthly)" "Unobservable Unobservable Unobservable"
expect "suspended" "$(verdicts "$WORK/live.json" suspended)" "Unobservable Unobservable Unobservable"
expect "zero" "$(verdicts "$WORK/live.json" zero)" "Unobservable Unobservable Unobservable"
expect "minutely" "$(verdicts "$WORK/live.json" minutely)" "Used Used Unused"
expect "web" "$(verdicts "$WORK/live.json" web)" "Used Used Unused"
expect "early" "$(verdicts "$WORK/live.json" early)" "Unused Used Unused"
expect "nobody" "$(verdicts "$WORK/live.json" nobody)" "Unused Unused Unused"
expect "why monthly" "$(why "$WORK/live.json" monthly | sed 's/, and the window is .*//')" "its CronJob demo/monthly runs less often than the window: up to 31d pass between two runs"
expect "why suspended" "$(why "$WORK/live.json" suspended)" "its CronJob demo/suspended did not run in the window and is suspended: it never ran"
expect "why zero" "$(why "$WORK/live.json" zero)" "its only workload, Deployment demo/zero, is scaled to zero"
expect "the note of early" "$(note "$WORK/live.json" early)" "the pods of its Deployment demo/early started before the window, so startup-only calls are not in the window; restart before acting"
expect "the note of web and minutely" "$(note "$WORK/live.json" web)$(note "$WORK/live.json" minutely)" ""

step "   the same without the workloads"
k get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml --show-managed-fields >"$WORK/rbac.yaml"
report "$WORK/file.json" --snapshot-file "$WORK/rbac.yaml"
for name in monthly suspended zero; do expect "$name" "$(verdicts "$WORK/file.json" "$name")" "Unused Unused Unused"; done
# flat prints one line for each permission: who holds it where, the verdict,
# the reason and the note. The window goes on between two reports.
flat() {
	jq -r '.subjects[] | .subject as $s | .bindings[] | .binding.name as $b | .rules[] | . as $r | .permissions[]
		| [$s.kind, $s.namespace, $s.name, $b, $r.ruleIndex, .verb, .apiGroup, .resource, .nonResourceURL, .verdict, .reason, $r.note] | join("|")' "$1" |
		sed -E 's/the window is [0-9a-z ]+/the window is as long as it is/' | sort
}
changed() { # field of flat; what it was and is, for each verdict that the workloads change
	paste -d '|' <(flat "$WORK/file.json") <(flat "$WORK/live.json") | awk -F '|' -v f="$1" '$10 != $22 {print (f ? $f " " : "") $10 " to " $22}' | sort | uniq -c | sed 's/^ *//'
}
# system:authenticated holds built-in grants, and every ServiceAccount is in it.
expect "what changed, but for groups" "$(changed 3 | grep -v system:authenticated)" $'3 monthly Unused to Unobservable\n3 suspended Unused to Unobservable\n3 zero Unused to Unobservable'
expect "what changed, in the whole cluster" "$(changed 0 | sed 's/^[0-9]* //')" "Unused to Unobservable"
printf '        %-12s %s\n' without "$(counts "$WORK/file.json")" with "$(counts "$WORK/live.json")"
if [[ -n ${OLD_BIN:-} ]]; then
	"$OLD_BIN" report --db "$DB" --cluster "$CLUSTER" --format json --out "$WORK/old.json" --context "$CTX" 2>>"$WORK/report.log"
	printf '        %-12s %s\n' OLD_BIN "$(counts "$WORK/old.json")"
fi

step "   the RBAC the collector stored"
report "$WORK/stored.json" --rbac stored
expect "verdicts, reasons and notes that differ" "$(diff <(flat "$WORK/live.json") <(flat "$WORK/stored.json"))" ""

step "   generate and check"
"$BIN" generate --db "$DB" --cluster "$CLUSTER" --context "$CTX" --all --format json --out "$WORK/plans.json" 2>>"$WORK/report.log"
dropped() { jq -r --arg name "$1" '[.plans[] | select(.subject.name == $name) | .dropped[]?.permission.resource // empty] | sort | join(" ")' "$WORK/plans.json"; }
for name in monthly suspended zero; do expect "generate drops of $name" "$(dropped "$name")" ""; done
expect "generate drops of web" "$(dropped web)" "secrets"
expect "generate drops of early" "$(dropped early)" "secrets services"
role "services, configmaps" >"$WORK/after.yaml"
for strict in "" --strict; do
	code=0
	"$BIN" check --db "$DB" --cluster "$CLUSTER" --context "$CTX" --after "$WORK/after.yaml" ${strict:+"$strict"} --format json --out "$WORK/check.json" 2>>"$WORK/report.log" || code=$?
	expect "check without Secrets ${strict:-, exit code}" "$code" "$([[ -z $strict ]] && echo 0 || echo 1)"
done
expect "check cannot vouch for" "$(jq -r '[.losses[].subject.name] | sort | unique | join(" ")' "$WORK/check.json")" "monthly suspended zero"

step "2. a login that may list what the chart's ClusterRole of 0.4.0 has"
k -n demo create serviceaccount reader >/dev/null
reader() { # the kinds of apps, of batch, and of the core group if any
	local core=""
	[[ -z $3 ]] || core="- {apiGroups: [\"\"], resources: [$3], verbs: [list]}"
	k apply -f - >/dev/null <<YAML
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: krg-reader}
rules:
- {apiGroups: [rbac.authorization.k8s.io], resources: [roles, clusterroles, rolebindings, clusterrolebindings], verbs: [list]}
- {apiGroups: [apps], resources: [$1], verbs: [list]}
- {apiGroups: [batch], resources: [$2], verbs: [list]}
$core
YAML
	sleep 2 # for the authorizer's cache
}
reader replicasets jobs pods
k create clusterrolebinding krg-reader --clusterrole=krg-reader --serviceaccount=demo:reader >/dev/null
demo_kubeconfig reader
report "$WORK/reader.json" --kubeconfig "$WORK/reader.kubeconfig"
expect "monthly" "$(verdicts "$WORK/reader.json" monthly)" "Unused Unused Unused"
missing() { jq -r '.confidence[] | select(startswith("Of the cluster")) | sub(" were not listed.*"; "")' "$WORK/reader.json"; }
expect "the report says what is missing" "$(missing)" "Of the cluster's workloads, cronjobs, daemonsets, deployments, statefulsets"
reader "replicasets, deployments, statefulsets, daemonsets" "jobs, cronjobs" pods
report "$WORK/reader.json" --kubeconfig "$WORK/reader.kubeconfig"
for name in "${accounts[@]}"; do
	expect "with the four kinds: $name" "$(verdicts "$WORK/reader.json" "$name")" "$(verdicts "$WORK/live.json" "$name")"
done
reader "deployments, statefulsets, daemonsets" cronjobs ""
report "$WORK/reader.json" --kubeconfig "$WORK/reader.kubeconfig"
for name in "${accounts[@]}"; do
	expect "with the chart's default ClusterRole: $name" "$(verdicts "$WORK/reader.json" "$name")" "$(verdicts "$WORK/live.json" "$name")"
done
expect "the note of early" "$(note "$WORK/reader.json" early)" ""
expect "the report says what is missing" "$(missing)" "Of the cluster's workloads, jobs, pods, replicasets"

step "3. suspended is resumed, zero scaled up, early restarted"
now=$(date +%s)
k -n demo patch cronjob suspended -p '{"spec":{"suspend":false}}' >/dev/null
k -n demo scale deployment zero --replicas=1 >/dev/null
k -n demo rollout restart deployment/early >/dev/null
for name in zero early; do k -n demo rollout status "deployment/$name" --timeout=180s >/dev/null; done
ran suspended "$now"
sleep 8
report "$WORK/after.json" --context "$CTX"
for name in suspended zero early; do
	expect "$name" "$(verdicts "$WORK/after.json" "$name")" "Used Used Unused"
	expect "the reasons and the note of $name" "$(why "$WORK/after.json" "$name")$(note "$WORK/after.json" "$name")" ""
done
expect "monthly" "$(verdicts "$WORK/after.json" monthly)" "Unobservable Unobservable Unobservable"

if [[ $failures -ne 0 ]]; then
	echo "e2e-cronjob: $failures check(s) failed"
	exit 1
fi
echo "e2e-cronjob: PASS"
