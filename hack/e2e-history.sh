#!/usr/bin/env bash
# The history of a cluster's RBAC, kept by collectors on a cluster. Run it on
# the Postgres of hack/pg.sh:
#
#   make build && hack/pg.sh hack/e2e-history.sh
#
# It creates the kind cluster krg-history, and a Postgres container beside it
# for part 3, and deletes both. About seven minutes.
#
# 1. A collector reads the RBAC every 5s. For 60s nothing changes: one read is
#    folded and the rest are unchanged. A rule added to a role is a second
#    fold, a label on it a third. The collector stops for 30s, longer than the
#    17.5s its history allows between two reads, and starts again: a fourth,
#    and the history is unbroken since that read alone.
# 2. Two webhook collectors of the cluster share one Postgres database while a
#    role changes every second. Neither is refused, and the reads they count
#    are the lists the API server's audit log holds.
# 3. The upgrade of docs/deploy.md: release 0.3.0 of the chart as
#    krg_collector, which does not own the tables, and its central page as
#    krg_ui, both upgraded to this chart too early. The new collector stops,
#    because only the owner can add a column, and the old one goes on. After a
#    start with the owner's login it is ready. Until the new grants it answers
#    every batch 200 and stores its snapshot, the central page is not held, and
#    the log names the grant. The central page shows the cluster while there is
#    no table, and refuses it with the grant in the error once there is one.
#    After the SQL of the guide the same pods keep and read the history.
#
# BIN=<binary> runs another build in parts 1 and 2.
set -euo pipefail

CLUSTER=krg-history
CTX=kind-$CLUSTER
NODE=$CLUSTER-control-plane
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
IMAGE=${IMAGE:-kuberbacguard:e2e}
OLD_VERSION=0.3.0
OLD_IMAGE=ghcr.io/ruslanpylypiuk/kuberbacguard
OLD_CHART=oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard
PG_IMAGE=${PG_IMAGE:-postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579}
PG=krg-history-postgres
PG_HOST=postgres.database.svc
PSQL=${KRG_PSQL:?run me under hack/pg.sh}
HOSTPORT=${KRG_TEST_POSTGRES#*@}
HOSTPORT=${HOSTPORT%%/*}
UI_PORT=${UI_PORT:-18092}
COLLECT_NS=kuberbacguard
CENTRAL_NS=kuberbacguard-central
WORK=$(mktemp -d)
CREATED=""
FORWARD=""
PIDS=()
failures=0
# The cluster's context stays out of the caller's kubeconfig.
export KUBECONFIG=$WORK/kubeconfig
# shellcheck source=lib/demo.sh
source "$ROOT/hack/lib/demo.sh"
# shellcheck source=lib/incluster.sh
source "$ROOT/hack/lib/incluster.sh"
# shellcheck source=lib/postgres.sh
source "$ROOT/hack/lib/postgres.sh"

cleanup() {
	status=$?
	for pid in "${PIDS[@]}" $FORWARD; do
		kill -TERM "$pid" 2>/dev/null || true
	done
	wait 2>/dev/null || true
	if [[ -n $CREATED ]]; then
		if [[ $status -ne 0 ]]; then
			for ns in "$COLLECT_NS" "$CENTRAL_NS"; do
				k -n "$ns" get pod -o wide >>"$WORK/pods.log" 2>&1 || true
				k -n "$ns" logs -l app.kubernetes.io/managed-by=Helm --all-containers --tail=50 --prefix >>"$WORK/pods.log" 2>&1 || true
			done
		fi
		docker rm -f -v "$PG" >/dev/null 2>&1 || true
		kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
	fi
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-history: FAIL, artifacts and logs kept in $WORK" >&2
	fi
}

fail() {
	echo "e2e-history: $*" >&2
	exit 1
}

check() { # description, got, want
	verdict "$1" "$2" test "$2" = "$3" || { echo "        want $3"; failures=$((failures + 1)); }
}

# until_is runs a command until it prints a value, at most for a number of
# seconds, and prints what it printed last.
until_is() { # value, seconds, command...
	local want=$1 end=$((SECONDS + $2)) got
	shift 2
	while got=$("$@"); [[ $got != "$want" && $SECONDS -lt $end ]]; do sleep 0.5; done
	echo "$got"
}

for tool in docker kind kubectl helm jq openssl curl python3; do
	command -v "$tool" >/dev/null || fail "$tool missing"
done
[[ -x $BIN ]] || fail "$BIN missing, run make build"
if grep -qx "$CLUSTER" <<<"$(kind get clusters 2>/dev/null)"; then
	fail "cluster $CLUSTER exists: this script creates it and deletes it"
fi
docker inspect "$PG" >/dev/null 2>&1 && fail "a container $PG exists: this script creates it and removes it"
trap cleanup EXIT

step "creating the kind cluster $CLUSTER"
# The kind config mounts paths relative to the working directory.
mkdir -p "$WORK/hack/kind" "$WORK/.kind-audit"
cp "$ROOT/hack/kind/audit-policy.yaml" "$WORK/hack/kind/"
"$ROOT/hack/k3s/webhook-certs.sh" "$WORK/.kind-webhook" 30443
CREATED=1
(cd "$WORK" && kind create cluster --name "$CLUSTER" --config "$ROOT/hack/kind/incluster.yaml" --wait 120s) >"$WORK/up.log" 2>&1 ||
	{ tail -30 "$WORK/up.log" >&2; fail "no cluster"; }
k create namespace history >/dev/null
k -n history create role grows --verb=get --resource=pods >/dev/null
sleep 5

# start <name> <db> [flags] starts a webhook collector that reads the RBAC
# every 5s, and sets pid and metrics, the address of its /metrics.
start() {
	local log=$WORK/$1.log
	metrics=""
	: >"$log"
	env -u PGPASSWORD "$BIN" collect --mode webhook --insecure-http --listen 127.0.0.1:0 --context "$CTX" --cluster "$CLUSTER" \
		--snapshot-refresh 5s --metrics-listen 127.0.0.1:0 --db "$2" "${@:3}" >"$log" 2>&1 &
	pid=$!
	PIDS+=("$pid")
	for _ in $(seq 1 100); do
		metrics=$(sed -n 's|.*serving /metrics and /healthz on \(.*\)|\1|p' "$log")
		[[ -n $metrics ]] && kill -0 "$pid" 2>/dev/null && return
		sleep 0.1
	done
	cat "$log" >&2
	fail "collector $1 did not start"
}

stop() { # pid
	kill -TERM "$1" 2>/dev/null || true
	wait "$1" 2>/dev/null || true
}

# of_result prints the reads of a result in the metrics it reads from stdin.
of_result() { # result
	awk -v m="kuberbacguard_rbac_reads_total{result=\"$1\"}" '$1 == m {print $2}'
}

reads() { # address of /metrics, result
	curl -sS "http://$1/metrics" | of_result "$2"
}

stored() { # column; prints it from the history in part 1's SQLite database
	python3 -c 'import sqlite3, sys; print(sqlite3.connect(sys.argv[1]).execute("SELECT " + sys.argv[2] + " FROM history").fetchone()[0])' "$WORK/kbg.db" "$1"
}

step "=== 1. a collector that reads the RBAC every 5s"
start one "$WORK/kbg.db"
sleep 60
unchanged=$(reads "$metrics" unchanged)
check "60s without a change: folded" "$(reads "$metrics" folded)" 1
verdict "60s without a change: unchanged" "$unchanged (want 11 or 12)" test "$unchanged" -ge 11 -a "$unchanged" -le 12 || failures=$((failures + 1))
echo "  the history of $(k get roles,clusterroles,rolebindings,clusterrolebindings -A -o name | wc -l) objects takes $(stored 'length(body)') bytes"
k -n history patch role grows --type=json -p '[{"op": "add", "path": "/rules/-", "value": {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}}]' >/dev/null
sleep 11
check "a rule added: folded" "$(reads "$metrics" folded)" 2
k -n history label role grows team=a >/dev/null
sleep 11
check "a label added: folded" "$(reads "$metrics" folded)" 3
check "dropped or failed" "$(reads "$metrics" dropped) $(reads "$metrics" failed)" "0 0"
before=$(stored unbroken_at)
check "unbroken since the first read" "$(stored 'unbroken_at = from_at')" 1
stop "$pid"
step "no collector for 30s"
sleep 30
stopped=$(stored checked_at)
start one-again "$WORK/kbg.db"
check "a stretch nobody read: folded" "$((3 + $(until_is 1 10 reads "$metrics" folded)))" 4
verdict "unbroken since the read after it" "moved $((($(stored unbroken_at) - before) / 1000000000))s" test "$(stored unbroken_at)" -gt "$stopped" ||
	failures=$((failures + 1))
stop "$pid"

step "=== 2. two collectors on one database of Postgres $HOSTPORT"
pw=$(openssl rand -hex 16)
printf '%s\n' "$pw" >"$WORK/pw"
"$PSQL" -v pw="$pw" <<<"SET client_min_messages = warning; DROP DATABASE IF EXISTS krg_e2e WITH (FORCE); DROP ROLE IF EXISTS krg_e2e;
CREATE ROLE krg_e2e LOGIN PASSWORD :'pw'; CREATE DATABASE krg_e2e OWNER krg_e2e;"

# listed prints how often a collector listed the RoleBindings, which it does
# once a read.
listed() {
	docker exec "$NODE" cat /var/log/kubernetes/audit.log |
		jq -r 'select(.userAgent == "kuberbacguard" and .verb == "list" and .objectRef.resource == "rolebindings" and (.requestURI | contains("continue=") | not)) | .auditID' |
		sort -u | wc -l
}

counted() { # result...; prints the reads of these results both collectors count
	local result sum=0
	for result in "$@"; do
		sum=$((sum + $(reads "$metrics1" "$result") + $(reads "$metrics2" "$result")))
	done
	echo "$sum"
}

# uncounted prints the lists in the audit log less the reads both count. A
# read that ends between the two is in one of them alone, so ask again.
uncounted() { echo "$(($(listed) - before - $(counted folded unchanged dropped)))"; }

before=$(listed)
start pg-1 "postgres://krg_e2e@$HOSTPORT/krg_e2e?sslmode=disable" --db-password-file "$WORK/pw"
p1=$pid metrics1=$metrics
start pg-2 "postgres://krg_e2e@$HOSTPORT/krg_e2e?sslmode=disable" --db-password-file "$WORK/pw"
p2=$pid metrics2=$metrics
for i in $(seq 1 45); do
	k -n history label role grows --overwrite "round=$i" >/dev/null
	sleep 1
done
check "lists in the audit log not counted" "$(until_is 0 20 uncounted)" 0
echo "  $(counted folded) folded, $(counted unchanged) unchanged, $(counted dropped) dropped"
check "failed" "$(counted failed)" 0
check "refused for the cluster's identity" "$(cat "$WORK/pg-1.log" "$WORK/pg-2.log" | grep -c 'belongs to another cluster' || true)" 0
check "histories kept of the cluster" "$("$PSQL" -d krg_e2e -tA <<<"SELECT count(*) FROM history WHERE cluster = '$CLUSTER'")" 1
stop "$p1"
stop "$p2"

step "=== 3. release $OLD_VERSION of the chart, upgraded"
step "building $IMAGE"
docker build -q -t "$IMAGE" "$ROOT" >/dev/null
kind load docker-image "$IMAGE" --name "$CLUSTER" >"$WORK/load.log" 2>&1 || { cat "$WORK/load.log" >&2; fail "no image in the cluster"; }
postgres_up
postgres_reach kind

# owner_starts starts a collector of an image once as the tables' owner, with
# the command of docs/deploy.md, until it collects.
owner_starts() { # image
	local name=$PG-owner
	docker run -q -d --name "$name" --network kind -v "$WORK/pg/password:/password:ro" "$1" collect --mode webhook --insecure-http --listen 127.0.0.1:0 \
		--metrics-listen '' --no-snapshot --cluster none --cluster-uid none --db "postgres://kuberbacguard@$PG:5432/kuberbacguard?sslmode=require" \
		--db-password-file /password >/dev/null
	for _ in $(seq 1 60); do
		grep -q collecting <<<"$(docker logs "$name" 2>&1)" && break
		sleep 0.5
	done
	docker logs "$name" >"$WORK/owner.log" 2>&1
	docker rm -f "$name" >/dev/null
	grep -q collecting "$WORK/owner.log" || { cat "$WORK/owner.log" >&2; fail "the owner's collector of $1 did not start"; }
}

wait_ready=(--wait --timeout 3m)
release() { # install or upgrade, release, namespace, login, chart and its args...
	local verb=$1 release=$2 ns=$3 login=$4
	shift 4
	helm --kube-context "$CTX" "$verb" "$release" "$@" -n "$ns" --set database.url="postgres://$login@$PG_HOST:5432/kuberbacguard" \
		--set database.passwordSecret.name=kbg-db --set database.caSecret.name=kbg-db-ca "${wait_ready[@]}" >"$WORK/$verb-$release.txt" ||
		fail "helm $verb $release failed"
}
collector_args=(--set mode=webhook --set cluster="$CLUSTER" --set webhook.tls.secretName=kbg-webhook-tls --set publishSnapshot=true
	--set flushInterval=1s --set snapshotRefresh=5s)
old=("$OLD_CHART" --version "$OLD_VERSION")
new=("$ROOT/charts/kuberbacguard" --set image.repository="${IMAGE%:*}" --set image.tag="${IMAGE##*:}" --set image.pullPolicy=Never)

step "release $OLD_VERSION: its tables, its guide's logins, a collector and a central page"
owner_starts "$OLD_IMAGE:$OLD_VERSION"
# The guide of 0.3.0 had the same SQL and neither new table.
guide_sql "### A login for each component" | sed 's/, history, births//' | sql kuberbacguard
secrets "$COLLECT_NS"
secrets "$CENTRAL_NS"
k -n "$COLLECT_NS" create secret tls kbg-webhook-tls --cert="$WORK/.kind-webhook/tls.crt" --key="$WORK/.kind-webhook/tls.key" >/dev/null
release install kbg "$COLLECT_NS" krg_collector "${old[@]}" "${collector_args[@]}"
release install central "$CENTRAL_NS" krg_ui "${old[@]}" --set central.enabled=true

pod_metrics() {
	k get --raw "/api/v1/namespaces/$COLLECT_NS/services/http:kbg-kuberbacguard-metrics:9090/proxy/metrics"
}
pod_reads() { pod_metrics | of_result "$1"; }
batches() { # 200, or other for every other answer
	pod_metrics | awk -v want="$1" -F'[" ]' '$1 == "kuberbacguard_webhook_batches_total{code=" && ($2 == 200 ? "200" : "other") == want {n += $NF} END {print n + 0}'
}
more_batches() { test "$(batches 200)" -gt "$1" && echo yes || echo no; }
# audit_errors prints how many events the API server gave up sending.
audit_errors() {
	k get --raw /metrics | awk '$1 == "apiserver_audit_error_total{plugin=\"webhook\"}" {v = $2} END {print v + 0}'
}
snapshot_age() { sql kuberbacguard <<<"SELECT (extract(epoch FROM now()) - checked_at / 1000000000)::int FROM snapshots WHERE cluster = '$CLUSTER'"; }
collector_log() { k -n "$COLLECT_NS" logs deployment/kbg-kuberbacguard; }
logged() { # text; prints how many lines of the collector's log hold it
	collector_log | grep -cF -- "$1" || true
}
forward() {
	[[ -z $FORWARD ]] || { kill "$FORWARD" && wait "$FORWARD"; } 2>/dev/null || true
	k -n "$CENTRAL_NS" port-forward deployment/central-kuberbacguard-ui "$UI_PORT:8080" >"$WORK/port-forward.log" 2>&1 &
	FORWARD=$!
	for _ in $(seq 1 50); do
		curl -s -o /dev/null "http://localhost:$UI_PORT/" && return
		sleep 0.2
	done
	fail "no central page: $(cat "$WORK/port-forward.log")"
}
held() { curl -sS "http://localhost:$UI_PORT/api/v1/clusters" | jq -c --arg c "$CLUSTER" '.clusters[] | select(.name == $c) | .held != null'; }

view() { curl -sS -o "$WORK/view.json" -w '%{http_code}' "http://localhost:$UI_PORT/api/v1/view?cluster=$CLUSTER"; }

forward
check "$OLD_VERSION: held on the central page" "$(until_is false 90 held)" false
check "$OLD_VERSION: tables named history" "$(sql kuberbacguard <<<"SELECT count(*) FROM pg_tables WHERE tablename = 'history'")" 0

errors=$(audit_errors)
gave_up() { echo $(($(audit_errors) - errors)); }
pods() { k -n "$COLLECT_NS" get pod -l app.kubernetes.io/instance=kbg -o name | wc -l; }
stops() { # prints how often a pod's log says why it stopped
	k -n "$COLLECT_NS" logs -l app.kubernetes.io/instance=kbg --tail=-1 2>/dev/null | grep -cF "must be owner of table windows" || true
}

step "helm upgrade of both to this chart, before a start with the owner's login"
wait_ready=() # it does not get ready before the owner's start
release upgrade kbg "$COLLECT_NS" krg_collector "${new[@]}" "${collector_args[@]}"
wait_ready=(--wait --timeout 3m)
release upgrade central "$CENTRAL_NS" krg_ui "${new[@]}" --set central.enabled=true
forward
check "helm's notes name the grants" "$(grep -c 'GRANT .* ON history, births TO' "$WORK/upgrade-kbg.txt")" 2
check "too early: the new collector's log names the table" "$(until_is 1 60 stops)" 1
got=$(batches 200)
check "too early: the old one answers more batches 200" "$(until_is yes 60 more_batches "$got")" yes
check "too early: events the API server gave up" "$(gave_up)" 0
check "too early: the cluster's page" "$(view)" 200

step "a start of this version with the owner's login adds the column and the tables"
owner_starts "$IMAGE"
k -n "$COLLECT_NS" rollout restart deployment/kbg-kuberbacguard >/dev/null
k -n "$COLLECT_NS" rollout status deployment/kbg-kuberbacguard --timeout=120s >/dev/null || fail "the collector does not start after the owner's"
[[ $(until_is 1 60 pods) == 1 ]] || fail "the collector of $OLD_VERSION does not stop"
pod=$(k -n "$COLLECT_NS" get pod -l app.kubernetes.io/instance=kbg -o jsonpath='{.items[0].metadata.name}')
grant="GRANT SELECT, INSERT, UPDATE ON history TO krg_collector"
check "no grant: the log names it, once" "$(until_is 1 15 logged "permission denied for table history: $grant")" 1
got=$(batches 200)
check "no grant: more batches answered 200" "$(until_is yes 60 more_batches "$got")" yes
check "no grant: batches answered otherwise" "$(batches other)" 0
check "no grant: events the API server gave up" "$(gave_up)" 0
verdict "no grant: the stored snapshot's age" "$(snapshot_age)s" test "$(snapshot_age)" -le 10 || failures=$((failures + 1))
check "no grant: held on the central page" "$(until_is false 30 held)" false
check "no grant: folded, unchanged" "$(pod_reads folded) $(pod_reads unchanged)" "0 0"
verdict "no grant: failed" "$(pod_reads failed)" test "$(pod_reads failed)" -gt 0 || failures=$((failures + 1))
k -n "$CENTRAL_NS" rollout restart deployment/central-kuberbacguard-ui >/dev/null
k -n "$CENTRAL_NS" rollout status deployment/central-kuberbacguard-ui --timeout=120s >/dev/null || fail "the central page does not start"
forward
check "no grant: the cluster's page" "$(view)" 503
check "no grant: its error names the grant" "$(grep -c "permission denied for table history: GRANT SELECT ON history TO krg_ui" "$WORK/view.json" || true)" 1
collector_log | grep 'is not kept' | sed 's/^/  /'

step "the SQL of docs/deploy.md"
guide_sql "### Grant the history after an upgrade" | sql kuberbacguard
check "granted: folded" "$(until_is 1 15 pod_reads folded)" 1
check "granted: the log says so, once" "$(logged "is kept from this read on")" 1
sleep 11
verdict "granted: unchanged" "$(pod_reads unchanged)" test "$(pod_reads unchanged)" -gt 0 || failures=$((failures + 1))
check "granted: batches answered otherwise" "$(batches other)" 0
check "granted: held on the central page" "$(held)" false
check "granted: the cluster's page" "$(until_is 200 30 view)" 200
check "granted: its dates rest on the collector's first read" "$(jq -r .report.dating.from.by "$WORK/view.json")" read
check "clusters with a history" "$(sql kuberbacguard <<<"SELECT cluster FROM history")" "$CLUSTER"
check "clusters with a window: none of the owner's starts" "$(sql kuberbacguard <<<"SELECT cluster FROM windows")" "$CLUSTER"
check "the collector's pod, and its restarts" "$(k -n "$COLLECT_NS" get pod -l app.kubernetes.io/instance=kbg \
	-o jsonpath='{range .items[*]}{.metadata.name} {.status.containerStatuses[0].restartCount}{end}')" "$pod 0"
echo "  its memory: $(NS=$COLLECT_NS container_memory "$pod" collect)"

echo
if [[ $failures -ne 0 ]]; then
	echo "e2e-history: $failures check(s) failed"
	exit 1
fi
echo "e2e-history: PASS"
