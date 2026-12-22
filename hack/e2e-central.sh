#!/usr/bin/env bash
# The central page end to end: two clusters, one after the other, collect into
# one Postgres with the chart, and a central.enabled release shows both. It
# creates and deletes the clusters itself, on kind, or with RUNTIME=k3d on
# k3s, and runs Postgres as one container beside them. About 20 minutes.
#
# 1. Postgres serves TLS, which every pod verifies (verify-full). The database
#    and the logins come from the SQL of docs/deploy.md.
# 2. Cluster a: the chart in webhook mode with publishSnapshot, then the
#    demo/excess scenario of hack/lib/demo.sh. Its report from stored RBAC
#    passes the pass predicate. The cluster is deleted.
# 3. Cluster b: the same, its collector on krg_collector, which does not own
#    the tables, and its report on krg_report. Then the central release, on
#    krg_ui, which writes exceptions alone.
# 4. Through a port-forward, once a's RBAC is older than 15 minutes: both
#    clusters are listed, b's view passes the predicate and reads as its
#    report, and a is held. It reads nothing Unused, gives its RBAC's age and
#    no plan.
# 5. The central pod's ServiceAccount may do what one nobody granted anything
#    may, and the pod has no token. Its memory.peak is at most
#    MAX_CENTRAL_MIB (40). A node that dropped the binary's pages since the
#    collector started charges them to this pod, up to 28 MiB: see file.
# 6. The SQL of docs/deploy.md removes a. The page then lists b alone.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUNTIME=${RUNTIME:-kind}
IMAGE=${IMAGE:-kuberbacguard:e2e}
PG_IMAGE=${PG_IMAGE:-postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579}
PG=krg-central-postgres
UI_PORT=${UI_PORT:-18091}
MAX_CENTRAL_MIB=${MAX_CENTRAL_MIB:-40}
COLLECT_NS=kuberbacguard
CENTRAL_NS=kuberbacguard-central
# The name every cluster knows Postgres by, and its certificate holds.
PG_HOST=postgres.database.svc
WORK=$(mktemp -d)
CLUSTER=""
FORWARD=""
failures=0
# The clusters' contexts stay out of the caller's kubeconfig.
export KUBECONFIG=$WORK/kubeconfig
# shellcheck source=lib/demo.sh
source "$ROOT/hack/lib/demo.sh"
# shellcheck source=lib/ui.sh
source "$ROOT/hack/lib/ui.sh"
# shellcheck source=lib/incluster.sh
source "$ROOT/hack/lib/incluster.sh"

fail() {
	echo "e2e-central: $*" >&2
	exit 1
}

check() { # description, got, want
	verdict "$1" "$2" test "$2" = "$3" || { echo "        want $3"; failures=$((failures + 1)); }
}

case $RUNTIME in
kind) export SYSTEM_DEPLOYMENT=coredns ;;
k3d) export SYSTEM_DEPLOYMENT=traefik ;;
*) fail "RUNTIME must be kind or k3d" ;;
esac

# up creates the cluster krg-central-<name>, whose API server posts to the
# webhook on 127.0.0.1:30443, and lets it reach Postgres.
up() { # name
	local exists
	exists=$(if [[ $RUNTIME == kind ]]; then kind get clusters 2>/dev/null; else k3d cluster list --no-headers | awk '{print $1}'; fi)
	grep -qx "krg-central-$1" <<<"$exists" && fail "cluster krg-central-$1 exists: this script creates it and deletes it"
	step "=== cluster $1: creating it on $RUNTIME"
	CLUSTER=krg-central-$1
	if [[ $RUNTIME == kind ]]; then
		CTX=kind-$CLUSTER NODE=$CLUSTER-control-plane NETWORK=kind WEBHOOK_DIR=$ROOT/.kind-webhook
		make -s -C "$ROOT" kind-incluster-up CLUSTER="$CLUSTER" >"$WORK/up-$1.log" 2>&1 || { tail -30 "$WORK/up-$1.log" >&2; fail "no cluster"; }
		kind load docker-image "$IMAGE" --name "$CLUSTER" >/dev/null 2>&1
	else
		CTX=k3d-$CLUSTER NODE=k3d-$CLUSTER-server-0 NETWORK=k3d-$CLUSTER WEBHOOK_DIR=$ROOT/.k3s-webhook
		make -s -C "$ROOT" k3s-up K3S_CLUSTER="$CLUSTER" >"$WORK/up-$1.log" 2>&1 || { tail -30 "$WORK/up-$1.log" >&2; fail "no cluster"; }
		k3d image import "$IMAGE" -c "$CLUSTER" >/dev/null 2>&1
	fi
	docker network connect "$NETWORK" "$PG"
	k create namespace database >/dev/null
	k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Service
metadata: {name: postgres, namespace: database}
spec: {ports: [{port: 5432}]}
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: postgres-1, namespace: database, labels: {kubernetes.io/service-name: postgres}}
addressType: IPv4
ports: [{port: 5432}]
endpoints: [{addresses: [$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "$PG")]}]
YAML
}

down() {
	[[ -n $CLUSTER ]] || return 0
	docker network disconnect -f "$NETWORK" "$PG" >/dev/null 2>&1 || true
	if [[ $RUNTIME == kind ]]; then
		kind delete cluster --name "$CLUSTER" >/dev/null 2>&1
	else
		k3d cluster delete "$CLUSTER" >/dev/null 2>&1
	fi
	CLUSTER=""
}

stop_forward() {
	[[ -n $FORWARD ]] || return 0
	kill "$FORWARD" 2>/dev/null || true
	wait "$FORWARD" 2>/dev/null || true
	FORWARD=""
}

cleanup() {
	status=$?
	stop_forward
	if [[ $status -ne 0 && -n $CLUSTER ]]; then
		for NS in "$COLLECT_NS" "$CENTRAL_NS"; do
			k -n "$NS" get pod -o wide >>"$WORK/pods.log" 2>&1 || true
			k -n "$NS" logs -l app.kubernetes.io/managed-by=Helm --all-containers --tail=50 --prefix >>"$WORK/pods.log" 2>&1 || true
		done
	fi
	down || true
	docker rm -f -v "$PG" >/dev/null 2>&1 || true
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-central: FAIL, artifacts and the pods' last log lines kept in $WORK" >&2
	fi
}

sql() { # database; reads SQL from stdin
	docker exec -i "$PG" psql -X -q -A -t -v ON_ERROR_STOP=1 -U postgres -d "$1"
}

# guide_sql prints the SQL under a heading of docs/deploy.md, up to the next
# heading, with this run's password in place of '...'.
guide_sql() { # heading
	awk -v h="$1" '$0 == h {on = 1; next} on && /^#/ {exit} on && /^ *```sql$/ {code = 1; next} /^ *```$/ {code = 0} on && code' \
		"$ROOT/docs/deploy.md" | sed "s/'\.\.\.'/'$PASSWORD'/" | grep . || fail "docs/deploy.md has no SQL under $1"
}

postgres_up() {
	local i
	step "starting Postgres with TLS, and the database of docs/deploy.md"
	postgres_certs "$WORK/pg" "$PG_HOST"
	PASSWORD=$(openssl rand -hex 16)
	printf '%s' "$PASSWORD" >"$WORK/pg/password"
	printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 16)" >"$WORK/pg/env"
	# Postgres reads its key only from a file of its own user.
	# shellcheck disable=SC2016 # the container's shell expands $@
	docker run -d --name "$PG" --env-file "$WORK/pg/env" -v "$WORK/pg:/certs:ro" --entrypoint bash "$PG_IMAGE" -c \
		'install -o postgres -m 600 /certs/tls.key /certs/tls.crt /var/lib/postgresql/ && exec docker-entrypoint.sh "$@"' _ \
		postgres -c ssl=on -c ssl_cert_file=/var/lib/postgresql/tls.crt -c ssl_key_file=/var/lib/postgresql/tls.key >/dev/null
	for i in $(seq 1 120); do
		docker exec "$PG" pg_isready -q -h 127.0.0.1 -U postgres && break
		[[ $i -lt 120 ]] || fail "Postgres did not start: $(docker logs "$PG" 2>&1 | tail -5)"
		sleep 0.5
	done
	guide_sql "## Postgres" | sql postgres
}

# secrets writes the Secrets the chart mounts for the database.
secrets() { # namespace
	k create namespace "$1" >/dev/null
	k -n "$1" create secret generic kbg-db --from-file=password="$WORK/pg/password" >/dev/null
	k -n "$1" create secret generic kbg-db-ca --from-file=ca.crt="$WORK/pg/ca.crt" >/dev/null
}

install() { # release, namespace, login, helm args...
	local release=$1 ns=$2 login=$3
	shift 3
	helm --kube-context "$CTX" install "$release" "$ROOT/charts/kuberbacguard" -n "$ns" \
		--set image.repository="${IMAGE%:*}" --set image.tag="${IMAGE##*:}" --set image.pullPolicy=Never \
		--set database.url="postgres://$login@$PG_HOST:5432/kuberbacguard" --set database.passwordSecret.name=kbg-db \
		--set database.caSecret.name=kbg-db-ca "$@" --wait --timeout 3m >/dev/null || fail "helm install $release failed"
}

# stored_report runs report in a pod of the chart, from the RBAC in Postgres.
stored_report() { # namespace, target, login, cluster
	k -n "$1" exec "$2" -- kuberbacguard report --db "postgres://$3@$PG_HOST:5432/kuberbacguard" \
		--db-password-file /etc/kuberbacguard/db/password --cluster "$4" --rbac stored --format json
}

# collect installs a publishing webhook collector as cluster <name>, runs the
# scenario and waits until the report from stored RBAC passes the predicate.
# Every login has this run's one password, so the collector's pod can report
# with a login that reads, which the collector's own may not do.
collect() { # name, login, the report's login
	local name=$1 login=$2 reader=$3 report=$WORK/report-$1.json i
	demo_setup
	DEMO_AT=$(date +%s)
	secrets "$COLLECT_NS"
	k -n "$COLLECT_NS" create secret tls kbg-webhook-tls --cert="$WEBHOOK_DIR/tls.crt" --key="$WEBHOOK_DIR/tls.key" >/dev/null
	settle_retries
	step "installing the collector of $name as $login, with publishSnapshot"
	install kbg "$COLLECT_NS" "$login" --set mode=webhook --set cluster="$name" --set webhook.tls.secretName=kbg-webhook-tls \
		--set publishSnapshot=true --set flushInterval=1s
	for i in $(seq 1 90); do
		[[ $(sql kuberbacguard <<<"SELECT count(*) FROM windows WHERE cluster = '$name' AND events_counted > 0") == 1 ]] && break
		[[ $i -lt 90 ]] || fail "no batch of $name was delivered"
		sleep 1
	done
	step "acting as system:serviceaccount:demo:excess: list, get, watch, exec, apply"
	demo_kubeconfig
	demo_list
	demo_get
	demo_watch
	demo_exec
	demo_apply
	for i in $(seq 1 30); do
		stored_report "$COLLECT_NS" deployment/kbg-kuberbacguard "$reader" "$name" >"$report" 2>"$report.err" && demo_check "$report" >/dev/null && break
		sleep 2
	done
	step "report --rbac stored of $name"
	demo_check "$report" || fail "the report of $name fails the pass predicate: $(cat "$report.err")"
}

clusters() { curl -sS "$url/api/v1/clusters"; }
api() { # path with a query, cluster, curl args...
	local path=$1 name=$2
	shift 2
	curl -sS --compressed "$@" "$url/api/v1/$path&cluster=$name"
}
verdicts='[.report.subjects[].bindings[].rules[].permissions[].verdict] | unique | join(",")'

# rules lists what a ServiceAccount may do in a namespace.
rules() { # namespace/serviceaccount, namespace
	k auth can-i --list --as="system:serviceaccount:${1/\//:}" -n "$2" | tail -n +2 | sort
}

rows() { # cluster; prints its rows in each table
	sql kuberbacguard <<<"SELECT concat_ws(' ', (SELECT count(*) FROM windows WHERE cluster = '$1'), (SELECT count(*) FROM usage WHERE cluster = '$1'),
		(SELECT count(*) FROM cursors WHERE cluster = '$1'), (SELECT count(*) FROM snapshots WHERE cluster = '$1'), (SELECT count(*) FROM exceptions WHERE cluster = '$1'))"
}

for tool in docker "$RUNTIME" kubectl helm jq openssl curl; do
	command -v "$tool" >/dev/null || fail "$tool missing"
done
docker inspect "$PG" >/dev/null 2>&1 && fail "a container $PG exists: this script creates it and removes it"
trap cleanup EXIT
step "building $IMAGE"
docker build -q -t "$IMAGE" "$ROOT" >/dev/null
postgres_up

up a
collect a kuberbacguard kuberbacguard
guide_sql "### A login for each component" | sql kuberbacguard
step "deleting cluster a"
down

echo
up b
collect b krg_collector krg_report

step "installing the central page in cluster b, as krg_ui"
secrets "$CENTRAL_NS"
install central "$CENTRAL_NS" krg_ui --set central.enabled=true
check "the release's objects" "$(helm --kube-context "$CTX" -n "$CENTRAL_NS" get manifest central | awk '/^kind:/ {print $2}' | sort | tr '\n' ' ')" "Deployment "
pod=$(k -n "$CENTRAL_NS" get pod -l app.kubernetes.io/instance=central -o jsonpath='{.items[0].metadata.name}')
k -n "$CENTRAL_NS" port-forward deployment/central-kuberbacguard-ui "$UI_PORT:8080" >"$WORK/port-forward.log" 2>&1 &
FORWARD=$!
url=http://localhost:$UI_PORT
for _ in $(seq 1 50); do
	curl -s -o /dev/null "$url/" && break
	sleep 0.2
done
check "clusters listed" "$(clusters | jq -c '[.all, [.clusters[].name]]')" '[true,["a","b"]]'

age=$(clusters | jq '.clusters[] | select(.name == "a") | .rbacAge')
if [[ $age -lt 901 ]]; then
	step "a's RBAC was read ${age}s ago: waiting $((901 - age))s for the 15 minutes to pass"
	sleep $((901 - age))
fi
step "cluster b on the central page, against report --rbac stored in the central pod"
stored_report "$CENTRAL_NS" "$pod" krg_ui b >"$WORK/central-b.json"
ui_check "$url" "$WORK/central-b.json" none --get -d cluster=b || failures=$((failures + $?))
check "b is held" "$(clusters | jq -c '.clusters[] | select(.name == "b") | .held != null')" false

step "cluster a, whose collector is gone"
clusters | jq -c '.clusters[] | {name, rbacCheckedAt, rbacAge, auditLag, held: .held.reasons}' | sed 's/^/  /'
api "view?" a >"$WORK/view-a.json"
check "a is held, on the list and in its view" "$(clusters | jq -c '.clusters[] | select(.name == "a") | .held != null') $(jq -c '.held != null' "$WORK/view-a.json")" "true true"
check "a's verdicts" "$(jq -r "$verdicts" "$WORK/view-a.json")" "Unobservable,Used"
check "a's dangers to remove, and rules to narrow or remove" "$(jq -c '[(.report.risks.remove // [] | length), ([.report.subjects[].bindings[].rules[] | select(.suggestion)] | length)]' "$WORK/view-a.json")" '[0,0]'
check "a's RBAC age is past 15 minutes" "$(clusters | jq -c '.clusters[] | select(.name == "a") | .rbacAge > 900')" true
check "a's view says when RBAC was read" "$(jq -r '.held.reasons[0]' "$WORK/view-a.json" | sed -E 's/ at .* UTC,/ at <time>,/')" \
	"RBAC was last read at <time>, and its collector has stored none since: the grants may have changed"
check "a's plan" "$(api "plan?subject=ServiceAccount:demo/excess" a -o /dev/null -w '%{http_code}')" 409
check "an exception in a, written as krg_ui" "$(api "exceptions?" a -o /dev/null -w '%{http_code}' -H "Origin: $url" -H 'Content-Type: application/json' -d '{
	"subject": {"kind": "ServiceAccount", "namespace": "demo", "name": "excess"},
	"binding": {"kind": "RoleBinding", "namespace": "demo", "name": "excess"}, "role": {"kind": "Role", "namespace": "demo", "name": "excess"},
	"scope": {"kind": "permission", "ruleIndex": 0, "verb": "delete", "apiGroup": "", "resource": "pods"}, "duration": "7d"}')" 201
check "a's verdicts with it" "$(api "view?" a | jq -r "$verdicts")" "Excepted,Unobservable,Used"

step "what the central pod may do in cluster b"
account=$(k -n "$CENTRAL_NS" get pod "$pod" -o jsonpath='{.spec.serviceAccountName}')
rules "$CENTRAL_NS/$account" "$CENTRAL_NS" >"$WORK/central.rules"
rules demo/nobody-granted-this-one "$CENTRAL_NS" >"$WORK/nobody.rules"
sed 's/^/  /' "$WORK/central.rules"
check "ServiceAccount $account: rules nobody else has" "$(comm -23 "$WORK/central.rules" "$WORK/nobody.rules" | grep -c . || true)" 0
check "the collector's: list on roles and pods" "$(rules "$COLLECT_NS/kbg-kuberbacguard" "$CENTRAL_NS" | grep -Ec '^(roles\.rbac|pods ).*\[list\]')" 2
check "ClusterRoles of the chart" "$(k get clusterrole -l app.kubernetes.io/name=kuberbacguard -o jsonpath='{.items[*].metadata.name}')" kbg-kuberbacguard
check "the central pod's token volumes" "$(k -n "$CENTRAL_NS" get pod "$pod" -o json | jq '[.spec.volumes[] | select(.projected)] | length')" 0

step "memory of the central pod, after every view of both clusters"
for name in a b; do
	for idle in "" idle=3d idle=7d idle=30d; do api "view?$idle" "$name" -f -o /dev/null || failures=$((failures + 1)); done
done
peak=$(NS=$CENTRAL_NS cgroup_mib "$pod" ui memory.peak || echo 0)
echo "  $(NS=$CENTRAL_NS container_memory "$pod" ui)"
verdict "memory.peak" "$peak MiB (bound $MAX_CENTRAL_MIB)" test "$peak" -gt 0 -a "$peak" -le "$MAX_CENTRAL_MIB" || failures=$((failures + 1))
check "restarts of the central pod" "$(k -n "$CENTRAL_NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].restartCount}')" 0

step "removing cluster a with the SQL of docs/deploy.md"
echo "  rows of a in windows, usage, cursors, snapshots, exceptions: $(rows a)"
guide_sql "### Remove a retired cluster" | sed "s/'old-prod'/'a'/" | sql kuberbacguard
check "rows of a" "$(rows a)" "0 0 0 0 0"
check "clusters listed" "$(clusters | jq -c '[.clusters[].name]')" '["b"]'
# A page still open on a keeps its last view for up to ui.refresh.
check "a page still open on a: Unused" "$(api "view?" a | jq -c '[.. | strings | select(. == "Unused")] | length')" 0
api "view?" b | jq .report >"$WORK/view-b.json"
demo_check "$WORK/view-b.json" >/dev/null || { echo "  FAIL  b no longer passes the pass predicate"; failures=$((failures + 1)); }

echo
if [[ $failures -ne 0 ]]; then
	echo "e2e-central: $failures check(s) failed"
	exit 1
fi
echo "e2e-central: PASS"
