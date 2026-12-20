#!/usr/bin/env bash
# Checks that nothing reads Unused past the end of the audit log, on the
# k3d cluster from `make k3s-up`. It runs the demo/excess scenario, stops the
# collector, and gives Role demo/excess the rule list configmaps after the
# log's end. 40s later, with --max-audit-lag 30s, report, generate and serve
# must propose nothing; once the collector runs again, serve must read
# get secrets Unused within 10s. BASE_BIN=<binary of the merge base> first
# shows what the merge base made of the same database: the new rule Unused,
# and dropped by generate.
set -euo pipefail

CLUSTER=${CLUSTER:-krg-k3s}
CTX=${CTX:-k3d-$CLUSTER}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$ROOT/bin/kuberbacguard
AUDIT_LOG=${AUDIT_LOG:-$ROOT/.k3s-audit/audit.log}
PORT=${PORT:-18090}
WORK=$(mktemp -d)
DB=$WORK/kbg.db
COLLECTOR=""
SERVE=""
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
	stop "$COLLECTOR"
	stop "$SERVE"
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-lag: FAIL, artifacts and logs kept in $WORK" >&2
	fi
}
trap cleanup EXIT

collect_follow() {
	"$BIN" collect --db "$DB" --cluster "$CLUSTER" --audit-log "$AUDIT_LOG" --context "$CTX" "$@" \
		--flush-interval=1s --poll-interval=200ms --metrics-listen= >>"$WORK/collect.log" 2>&1 &
	COLLECTOR=$!
}

failures=0
check() { # description, got, want
	if [[ $2 == "$3" ]]; then
		printf '  PASS  %-52s %s\n' "$1" "$2"
	else
		printf '  FAIL  %-52s got %s, want %s\n' "$1" "$2" "$3"
		failures=$((failures + 1))
	fi
}

excess='.subjects[] | select(.subject == {"kind": "ServiceAccount", "name": "excess", "namespace": "demo"}) | .bindings[].rules[].permissions[]'
# verdicts: the verdict of each permission of demo/excess, as "verb resource verdict" lines
verdicts() { jq -r "$1 | $excess | \"\\(.verb) \\(.resource) \\(.verdict)\"" "$2" | sort; }
unused() { jq "[.. | objects | select(.verdict? == \"Unused\")] | length" "$1"; }

[[ -x $BIN ]] || { echo "e2e-lag: $BIN missing, run make build" >&2; exit 1; }
[[ -r $AUDIT_LOG ]] || { echo "e2e-lag: cannot read $AUDIT_LOG, run make k3s-up" >&2; exit 1; }

demo_setup

step "collecting the demo/excess scenario"
collect_follow --start=end
for _ in $(seq 1 100); do
	grep -q "reading audit.log from offset" "$WORK/collect.log" && break
	sleep 0.1
done
demo_kubeconfig
demo_list
demo_get
demo_watch
demo_exec
demo_apply
sleep 3
stop "$COLLECTOR"
COLLECTOR=""
"$BIN" collect --db "$DB" --cluster "$CLUSTER" --audit-log "$AUDIT_LOG" --context "$CTX" --follow=false --metrics-listen= >>"$WORK/collect.log" 2>&1
stopped=$(date +%s)

step "the collector is stopped: Role demo/excess gains list configmaps"
k -n demo patch role excess --type=json \
	-p '[{"op": "add", "path": "/rules/-", "value": {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["list"]}}]' >/dev/null

if [[ -n ${BASE_BIN:-} ]]; then
	step "the merge base on the same database"
	"$BASE_BIN" report --db "$DB" --cluster "$CLUSTER" --context "$CTX" --format json --out "$WORK/base.json"
	check "merge base: list configmaps" "$(verdicts . "$WORK/base.json" | grep '^list configmaps ' || true)" "list configmaps Unused"
	"$BASE_BIN" generate --db "$DB" --cluster "$CLUSTER" --context "$CTX" --subject ServiceAccount:demo/excess --out "$WORK/base-plan.yaml"
	check "merge base: generate drops list configmaps" \
		"$(awk '/Drops, never used:/ { f = 1; next } f && /^#   / { print; next } { f = 0 }' "$WORK/base-plan.yaml" | grep -c 'rule 4: list configmaps' || true)" 1
fi

sleep $((40 - ($(date +%s) - stopped)))
step "40s after the log's end, with --max-audit-lag 30s"
"$BIN" report --db "$DB" --cluster "$CLUSTER" --context "$CTX" --max-audit-lag 30s --format json --out "$WORK/report.json"
check "report: permissions that read Unused" "$(unused "$WORK/report.json")" 0
first=$(jq -r '.warnings[0] // ""' "$WORK/report.json")
check "report: the first warning names the log's end and the flag" \
	"$([[ $first == "The audit log ends at "*"--max-audit-lag"* ]] && echo yes || echo "$first")" yes
check "report: list configmaps" "$(verdicts . "$WORK/report.json" | grep '^list configmaps ' | cut -d' ' -f3)" Unobservable
plan_status=0
"$BIN" generate --db "$DB" --cluster "$CLUSTER" --context "$CTX" --max-audit-lag 30s --subject ServiceAccount:demo/excess \
	--out "$WORK/plan.yaml" 2>"$WORK/generate.err" || plan_status=$?
check "generate: drops nothing" "$plan_status $(grep -c 'no plan: The audit log ends at' "$WORK/generate.err")" "1 1"
echo "  generate: $(cat "$WORK/generate.err")"

"$BIN" serve --db "$DB" --cluster "$CLUSTER" --context "$CTX" --max-audit-lag 30s --refresh 2s \
	--listen "127.0.0.1:$PORT" --health-listen "" >"$WORK/serve.log" 2>&1 &
SERVE=$!
url=http://127.0.0.1:$PORT
for _ in $(seq 1 50); do
	curl -sf -o "$WORK/view.json" "$url/api/v1/view" && break
	sleep 0.2
done
check "serve: the same verdicts as report" \
	"$(diff <(verdicts .report "$WORK/view.json") <(verdicts . "$WORK/report.json") >/dev/null && echo same || echo differ)" same
check "serve: held" "$(jq -r '.held.reasons[0] | startswith("The audit log ends at")' "$WORK/view.json")" true
check "serve: the plan" "$(curl -s -o "$WORK/plan.err" -w '%{http_code}' --get --data-urlencode "subject=ServiceAccount:demo/excess" "$url/api/v1/plan")" 409

step "the collector runs again"
collect_follow
started=$(date +%s)
secrets=""
while (($(date +%s) - started <= 10)); do
	curl -sf -o "$WORK/view.json" "$url/api/v1/view" &&
		secrets=$(verdicts .report "$WORK/view.json" | grep '^get secrets ' | cut -d' ' -f3)
	[[ $secrets == Unused ]] && break
	sleep 1
done
check "serve: get secrets within 10s ($(($(date +%s) - started))s)" "$secrets" Unused

if [[ $failures -ne 0 ]]; then
	echo "e2e-lag: $failures check(s) failed"
	exit 1
fi
echo "e2e-lag: PASS"
