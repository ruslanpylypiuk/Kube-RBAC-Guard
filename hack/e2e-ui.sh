#!/usr/bin/env bash
# Runs `kuberbacguard serve` on the host against a copy of a database written
# by hack/e2e.sh (KEEP_DB), reading the live cluster, and checks
# /api/v1/view with auth none, then basic. The view must resolve
# kube-system/traefik to a Deployment and read demo/excess exactly as
# `report` does.
#
# With ALL_CLUSTERS=1 it runs `serve --all-clusters` instead, and no cluster
# has to run: DB holds at least two, each with the demo scenario and the RBAC
# `collect --publish-snapshot` stored. Each view must read as `report --rbac
# stored` does, an exception in one cluster must leave another's view as it
# was, and stored RBAC past --max-rbac-age must hold every view. Each
# cluster's summary in the list must be what its default view counts, and
# without removals once it is held.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CLUSTER=${CLUSTER:-krg-k3s}
CTX=${CTX:-k3d-$CLUSTER}
DB=${DB:?DB=<database written by hack/e2e.sh with KEEP_DB>}
BIN=$ROOT/bin/kuberbacguard
PORT=${PORT:-18080}
HEALTH_PORT=${HEALTH_PORT:-18081}
WORK=$(mktemp -d)
SERVE=""
# shellcheck source=lib/demo.sh
source "$ROOT/hack/lib/demo.sh"
# shellcheck source=lib/ui.sh
source "$ROOT/hack/lib/ui.sh"

stop_serve() {
	if [[ -n $SERVE ]] && kill -0 "$SERVE" 2>/dev/null; then
		kill -TERM "$SERVE"
		wait "$SERVE" 2>/dev/null || true
	fi
	SERVE=""
}

cleanup() {
	status=$?
	stop_serve
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-ui: FAIL, artifacts and serve logs kept in $WORK" >&2
	fi
}
trap cleanup EXIT

live=(--cluster "$CLUSTER" --context "$CTX")
start_serve() { # serve flags...
	"$BIN" serve --db "$WORK/kbg.db" ${live[@]+"${live[@]}"} \
		--listen "127.0.0.1:$PORT" --health-listen "127.0.0.1:$HEALTH_PORT" "$@" >>"$WORK/serve.log" 2>&1 &
	SERVE=$!
	for _ in $(seq 1 50); do
		curl -sf "http://127.0.0.1:$HEALTH_PORT/healthz" >/dev/null 2>&1 && return 0
		kill -0 "$SERVE" 2>/dev/null || break
		sleep 0.1
	done
	echo "e2e-ui: serve did not start" >&2
	cat "$WORK/serve.log" >&2
	return 1
}

expect_status() { # want, description, curl args...
	local want=$1 what=$2 got
	shift 2
	got=$(curl -s -o /dev/null -w '%{http_code}' "$@" "$url/api/v1/view")
	printf '  %-4s  %-44s %s\n' "$([[ $got == "$want" ]] && echo PASS || echo FAIL)" "$what" "$got"
	[[ $got == "$want" ]] || failures=$((failures + 1))
}

check() { # description, got, want
	if [[ $2 == "$3" ]]; then
		printf '  PASS  %-44s %s\n' "$1" "$2"
	else
		printf '  FAIL  %-44s got %s, want %s\n' "$1" "$2" "$3"
		failures=$((failures + 1))
	fi
}

below() { # description, got, limit, unit
	check "$1, $2 $4 (limit $3)" "$(awk -v v="$2" -v max="$3" 'BEGIN { print (v <= max ? "ok" : "over") }')" ok
}

api() { # path, cluster, curl args...
	local path=$1 name=$2
	shift 2
	curl -sS --compressed "$@" "$url/api/v1/$path$([[ $path == *\?* ]] && echo '&' || echo '?')cluster=$name"
}

# summaries asks for the clusters until each summary is up to date, and prints
# the last answer.
summaries() {
	local list
	for _ in $(seq 1 600); do
		list=$(curl -sS "$url/api/v1/clusters")
		[[ $(jq '.counting // false' <<<"$list") == true ]] || break
		sleep 0.02
	done
	echo "$list"
}

# check_summary compares a cluster's summary with its default view, counted
# here with jq: system identities hidden, what Kubernetes maintains aside.
check_summary() { # list, cluster
	local summary idle counts
	summary=$(jq -cS --arg n "$2" '.clusters[] | select(.name == $n) | .summary | del(.covered)' <<<"$1")
	idle=$(jq -r .idle <<<"$summary")
	# shellcheck disable=SC2016 # jq's variables
	counts=$(api "view${idle:+?idle=$idle}" "$2" | jq -cS '
		def unused: [.bindings[] | select((.managed.binding and .managed.role) | not) | .rules[].permissions[] | select(.verdict == "Unused")] | length;
		.held as $held | .report as $r | [$r.subjects[] | select(.system | not)] as $own | [$own[].subject] as $shown
		| def own: select(.everyone or (.subject as $s | any($shown[]; . == $s)));
		[($r.risks.remove, $r.risks.narrow, $r.risks.review)[] | own] as $risks
		| {idle: .defaultIdle, dangerous: ($risks | length), critical: ([$risks[] | select(.level == "Critical")] | length), excepted: ([$r.risks.kept[] | own] | length)}
		+ if $held then {} else {removals: {unused: ([$own[] | unused] | add // 0), candidates: ([$own[] | select(unused > 0)] | length),
			total: ([$own[].bindings[].rules[].permissions[]] | length)}} end')
	check "$2: its summary is its view's" "$summary" "$counts"
}

all_clusters() {
	local list name names first second idle before ms mib plan age verdict start
	live=()
	step "serve --all-clusters, every stored RBAC younger than its limit"
	start_serve --all-clusters --max-rbac-age 24h --max-audit-lag 24h
	list=$(curl -sS "$url/api/v1/clusters")
	names=$(jq -r '.clusters[].name' <<<"$list")
	check "every cluster is served, none held" "$(jq -c '[.all, (.clusters | length > 1), any(.clusters[]; .held)]' <<<"$list")" '[true,true,false]'
	first=$(sed -n 1p <<<"$names")
	second=$(sed -n 2p <<<"$names")
	for name in $names; do
		echo "  cluster $name: $(jq -c --arg n "$name" '.clusters[] | select(.name == $n) | {end, rbacAge, auditLag}' <<<"$list")"
		"$BIN" report --db "$WORK/kbg.db" --cluster "$name" --rbac stored --max-rbac-age 24h --max-audit-lag 24h --format json --out "$WORK/report-$name.json"
		ui_check "$url" "$WORK/report-$name.json" none --get -d "cluster=$name" || failures=$((failures + $?))
	done
	check "a view of no cluster, and of an unknown one" \
		"$(for q in "" "?cluster=no-such"; do curl -s -o /dev/null -w '%{http_code} ' "$url/api/v1/view$q"; done)" "400 404 "

	list=$(summaries)
	for name in $names; do check_summary "$list" "$name"; done

	step "an exception in $first"
	verdict='.report.subjects[] | select(.subject.namespace == "demo" and .subject.name == "excess") | .bindings[].rules[].permissions[] | select(.verb == "delete" and .resource == "pods") | .verdict'
	before=$(api view "$second" | shasum)
	check "it is stored" "$(api exceptions "$first" -o /dev/null -w '%{http_code}' -H "Origin: $url" -H 'Content-Type: application/json' -d '{
		"subject": {"kind": "ServiceAccount", "namespace": "demo", "name": "excess"},
		"binding": {"kind": "RoleBinding", "namespace": "demo", "name": "excess"}, "role": {"kind": "Role", "namespace": "demo", "name": "excess"},
		"scope": {"kind": "permission", "ruleIndex": 0, "verb": "delete", "apiGroup": "", "resource": "pods"}, "duration": "7d"}')" 201
	check "delete pods in $first, in $second" "$(api view "$first" | jq -r "$verdict") $(api view "$second" | jq -r "$verdict")" "Excepted Unused"
	check "the view of $second is byte for byte as before" "$(api view "$second" | shasum)" "$before"
	check "exceptions of $second" "$(api exceptions "$second")" '{"exceptions":[]}'
	list=$(summaries)
	for name in $first $second; do check_summary "$list" "$name"; done
	stop_serve

	step "every view opened once"
	start_serve --all-clusters --max-rbac-age 24h --max-audit-lag 24h
	start=$(date +%s%N)
	summaries >/dev/null
	echo "  every summary counted $((($(date +%s%N) - start) / 1000000)) ms after the first list was asked for"
	for name in $names; do
		for idle in "view" "view?idle=3d" "view?idle=7d" "view?idle=30d"; do api "$idle" "$name" -o /dev/null -f || failures=$((failures + 1)); done
	done
	mib=$(awk '/VmHWM/ { printf "%.1f", $2 / 1024 }' "/proc/$SERVE/status" 2>/dev/null || ps -o rss= -p "$SERVE" | awk '{ printf "%.1f", $1 / 1024 }')
	below "$(wc -l <<<"$names" | tr -d ' ') clusters: peak resident memory" "$mib" "${MAX_MIB:-100}" MiB
	ms=$(for _ in 1 2 3 4 5 6 7 8 9; do curl -s -o /dev/null -w '%{time_total}\n' "$url/api/v1/clusters"; done | sort -n | sed -n 5p | awk '{ printf "%.1f", $1 * 1000 }')
	below "GET /api/v1/clusters, median of 9" "$ms" "${MAX_LIST_MS:-50}" ms
	stop_serve

	step "serve --all-clusters --max-rbac-age 1m, every stored RBAC older"
	start_serve --all-clusters --max-rbac-age 1m --max-audit-lag 24h
	age=$(curl -sS "$url/api/v1/clusters" | jq '[.clusters[].rbacAge] | min')
	if [[ $age -lt 60 ]]; then sleep $((60 - age)); fi
	list=$(summaries)
	check "every cluster is listed as held" "$(jq -c 'all(.clusters[]; .held)' <<<"$list")" true
	check "no removal count in the list" "$(jq -c '[.clusters[] | .summary | has("removals")] | unique' <<<"$list")" '[false]'
	for name in $names; do check_summary "$list" "$name"; done
	for name in $names; do
		plan=$(api "plan?subject=ServiceAccount:demo/excess" "$name" -o /dev/null -w '%{http_code}')
		check "$name: held, its verdicts, its plan" "$(api view "$name" | jq -r '"\(.held != null) \([.report.subjects[].bindings[].rules[].permissions[].verdict] | unique | join(","))"') $plan" \
			"true $([[ $name == "$first" ]] && echo "Excepted,")Unobservable,Used 409"
	done
	stop_serve
}

[[ -x $BIN ]] || { echo "e2e-ui: $BIN missing, run make build" >&2; exit 1; }
cp "$DB" "$WORK/kbg.db"
failures=0
url=http://127.0.0.1:$PORT
if [[ -n ${ALL_CLUSTERS:-} ]]; then
	all_clusters
	if [[ $failures -ne 0 ]]; then
		echo "e2e-ui: $failures check(s) failed"
		exit 1
	fi
	echo "e2e-ui: PASS"
	exit 0
fi
"$BIN" report --db "$WORK/kbg.db" --cluster "$CLUSTER" --context "$CTX" --format json --out "$WORK/report.json"

step "serve --auth none"
start_serve --auth none
ui_check "$url" "$WORK/report.json" none || failures=$((failures + $?))
expect_status 403 "a foreign Host header is refused" -H "Host: rebind.example:$PORT"
stop_serve

step "serve --auth basic"
password=$(openssl rand -hex 12)
htpasswd -nbB alice "$password" >"$WORK/htpasswd"
start_serve --auth basic --htpasswd-file "$WORK/htpasswd"
expect_status 401 "view without credentials"
expect_status 401 "view with a wrong password" -u alice:wrong
expect_status 200 "view with the password" -u "alice:$password"
ui_check "$url" "$WORK/report.json" basic -u "alice:$password" || failures=$((failures + $?))
stop_serve

# Once the inputs are read, the first request for each preset derives its
# view: a plan request reads them without deriving one. Median of 5 starts.
step "first request for a preset"
for _ in 1 2 3 4 5; do
	start_serve --auth none
	curl -s -o /dev/null --get --data-urlencode "subject=ServiceAccount:demo/excess" "$url/api/v1/plan"
	for idle in all 3d 7d 30d; do
		query=$([[ $idle == all ]] || echo "?idle=$idle")
		curl -s -o /dev/null --compressed -w '%{time_total}\n' "$url/api/v1/view$query" >>"$WORK/first-$idle"
	done
	stop_serve
done
for idle in all 3d 7d 30d; do
	ms=$(sort -n "$WORK/first-$idle" | sed -n 3p | awk '{ printf "%.1f", $1 * 1000 }')
	ok=$(awk -v ms="$ms" 'BEGIN { print (ms <= 10 ? "PASS" : "FAIL") }')
	printf '  %-4s  %-44s %s ms\n' "$ok" "first request for idle=$idle, median of 5" "$ms"
	[[ $ok == PASS ]] || failures=$((failures + 1))
done

if [[ $failures -ne 0 ]]; then
	echo "e2e-ui: $failures check(s) failed"
	exit 1
fi
echo "e2e-ui: PASS"
