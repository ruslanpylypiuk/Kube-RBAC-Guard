#!/usr/bin/env bash
# A cluster moves from SQLite to Postgres with copy, and keeps its counts and
# the history of its RBAC. Run it on the Postgres of hack/pg.sh:
#
#   make build && hack/pg.sh hack/e2e-copy.sh
#
# 1. A webhook collector on SQLite gets the first two of four batches of the
#    fixture's events and stops. copy moves the cluster to Postgres, and a
#    collector on Postgres gets the other two. The report from Postgres
#    equals that of one SQLite collector that got all four without a stop.
#    The Postgres collector was not refused for its identity, and a second
#    copy is refused.
# 2. Without the copy, a collector on a new Postgres database that gets the
#    last two batches reports otherwise, so the comparison can fail.
# 3. copy moves a cluster of 20,000 usage rows, and a history of the 15,400
#    objects that a stand-in for its API server lists, from SQLite to
#    Postgres. The run prints the time and peak memory of the copy, and fails
#    above COPY_MAX_SECONDS (2) or COPY_MAX_MIB (100).
# 4. A collector of that cluster on Postgres reads the same RBAC. Its first
#    read counts as unchanged, and the history is the one SQLite holds. On a
#    database without the copy the same read is folded, so the check can fail.
#
# The collectors and copy read the password from a file only. BIN=<binary>
# runs another build. One whose copy has no history fails at 4.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
FIXTURE=$ROOT/internal/audit/testdata/kind-events.jsonl
SNAPSHOT=$ROOT/internal/report/testdata/snapshot.yaml
PSQL=${KRG_PSQL:?run me under hack/pg.sh}
COPY_MAX_SECONDS=${COPY_MAX_SECONDS:-2}
COPY_MAX_MIB=${COPY_MAX_MIB:-100}
WORK=$(mktemp -d)
HOSTPORT=${KRG_TEST_POSTGRES#*@}
HOSTPORT=${HOSTPORT%%/*}
url() { echo "postgres://krg_e2e@$HOSTPORT/$1?sslmode=disable"; }
DB=$(url krg_e2e)
PIDS=()

cleanup() {
	status=$?
	for pid in "${PIDS[@]}"; do
		kill -TERM "$pid" 2>/dev/null || true
	done
	wait 2>/dev/null || true
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-copy: FAIL, artifacts and logs kept in $WORK" >&2
	fi
}
trap cleanup EXIT

fail() {
	echo "e2e-copy: $*" >&2
	exit 1
}

[[ -x $BIN ]] || fail "$BIN missing, run make build"
command -v /usr/bin/time >/dev/null || fail "/usr/bin/time missing: it measures the copy's peak memory"
command -v python3 >/dev/null || fail "python3 missing: it serves the RBAC of part 3"

# batch <name> <all|even|odd> writes $WORK/<name>.json: an EventList of the
# fixture's events whose audit ID is in the half, under audit IDs suffixed
# with <name>, moved in time so the last ends now.
batch() {
	jq -s --arg name "$1" --arg half "$2" --argjson now "$(date +%s)" '
		def secs: sub("\\.[0-9]+Z$"; "Z") | fromdate;
		(map(.stageTimestamp | secs) | max) as $end |
		def shift: ((secs + $now - $end) | todate | sub("Z$"; "")) + (capture("(?<f>\\.[0-9]+Z)$").f);
		([.[].auditID] | unique) as $ids |
		{kind: "EventList", apiVersion: "audit.k8s.io/v1", items: [.[]
			| select(.auditID as $id | $half == "all" or ($ids | index($id)) % 2 == (if $half == "even" then 0 else 1 end))
			| .auditID += "-" + $name
			| .requestReceivedTimestamp |= shift
			| .stageTimestamp |= shift]}' "$FIXTURE" >"$WORK/$1.json"
}

# start <name> <db> [flags] starts a webhook collector, logging to
# $WORK/<name>.log, and sets pid and port.
start() {
	port=""
	env -u PGPASSWORD "$BIN" collect --mode webhook --insecure-http --listen 127.0.0.1:0 --no-snapshot --cluster-uid e2e \
		--metrics-listen "" --db "$2" "${@:3}" >"$WORK/$1.log" 2>&1 &
	pid=$!
	for _ in $(seq 1 100); do
		port=$(sed -n 's|.*receiving audit webhook batches on http://127.0.0.1:\([0-9]*\).*|\1|p' "$WORK/$1.log" | tail -1)
		[[ -n $port ]] && kill -0 "$pid" 2>/dev/null && break
		port=""
		sleep 0.1
	done
	[[ -n $port ]] || { cat "$WORK/$1.log" >&2; fail "collector $1 did not start"; }
	PIDS+=("$pid")
}

# stop <pid> <name> sends SIGTERM, which the collector answers with a last
# flush, and fails unless it exits 0.
stop() {
	kill -TERM "$1"
	wait "$1" || { cat "$WORK/$2.log" >&2; fail "collector $2 exited $?"; }
}

# post <port> <batch> fails unless the collector answers 200.
post() {
	local code
	code=$(curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data-binary "@$WORK/$2.json" "http://127.0.0.1:$1/")
	[[ $code == 200 ]] || fail "batch $2 answered $code"
}

# serve_rbac starts an API server that lists 8,400 ClusterRoles and 7,000
# ClusterRoleBindings, last written on 3 Nov 2026, and nothing else. It writes
# $WORK/kubeconfig.
serve_rbac() {
	python3 - "$WORK/kubeconfig" >"$WORK/api.log" 2>&1 <<'PY' &
import json, sys, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GROUP = "rbac.authorization.k8s.io"
WRITTEN = "2026-11-03T10:00:00Z"

def meta(name, part):
    return {"name": name, "uid": str(uuid.uuid4()), "creationTimestamp": WRITTEN, "managedFields": [
        {"manager": "helm", "operation": "Apply", "time": WRITTEN, "fieldsType": "FieldsV1", "fieldsV1": {"f:" + part: {}}}]}

def rule(i):
    return {"apiGroups": ["example.com"], "verbs": ["get", "list", "watch"], "resources": [f"widgets{i}", f"widgets{i}/status"]}

roles = [{"metadata": meta(f"role-{i:05}", "rules"), "rules": [rule(i + j) for j in range(1 + i % 6)]} for i in range(8400)]
bindings = [{"metadata": meta(f"binding-{i:05}", "subjects"), "roleRef": {"apiGroup": GROUP, "kind": "ClusterRole", "name": f"role-{i:05}"},
             "subjects": [{"kind": "ServiceAccount", "namespace": f"team-{i % 90}", "name": f"app-{i}"}]} for i in range(7000)]
lists = {f"/apis/{GROUP}/v1/{path}": json.dumps({"kind": kind, "apiVersion": GROUP + "/v1", "metadata": {}, "items": items}).encode()
         for path, kind, items in [("clusterroles", "ClusterRoleList", roles), ("clusterrolebindings", "ClusterRoleBindingList", bindings),
                                   ("roles", "RoleList", []), ("rolebindings", "RoleBindingList", [])]}

class API(BaseHTTPRequestHandler):
    def do_GET(self):
        body = lists.get(self.path.split("?")[0])
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body or b"{}")

server = ThreadingHTTPServer(("127.0.0.1", 0), API)
with open(sys.argv[1], "w") as f:
    json.dump({"apiVersion": "v1", "kind": "Config", "current-context": "e2e",
               "clusters": [{"name": "e2e", "cluster": {"server": f"http://127.0.0.1:{server.server_port}"}}],
               "contexts": [{"name": "e2e", "context": {"cluster": "e2e", "user": "e2e"}}], "users": [{"name": "e2e", "user": {}}]}, f)
server.serve_forever()
PY
	PIDS+=("$!")
	for _ in $(seq 1 100); do
		[[ -s $WORK/kubeconfig ]] && return
		sleep 0.1
	done
	cat "$WORK/api.log" >&2
	fail "the API server of part 3 did not start"
}

# first_read <name> <db> starts a collector of the perf cluster on Postgres
# until its first read of the RBAC, and sets result to what that did to the
# history.
first_read() {
	local metrics
	result=""
	start "$1" "$2" --db-password-file "$WORK/pw" --cluster perf --cluster-uid perf --no-snapshot=false \
		--kubeconfig "$WORK/kubeconfig" --metrics-listen 127.0.0.1:0
	metrics=$(sed -n 's|.*serving /metrics and /healthz on \(.*\)|\1|p' "$WORK/$1.log")
	for _ in $(seq 1 100); do
		result=$(curl -sS "http://$metrics/metrics" | sed -n 's/^kuberbacguard_rbac_reads_total{result="\([a-z]*\)"} 1$/\1/p')
		[[ -n $result ]] && break
		sleep 0.1
	done
	stop "$pid" "$1"
}

report() { # db out [flags]
	env -u PGPASSWORD "$BIN" report --db "$1" --snapshot-file "$SNAPSHOT" --format json "${@:3}" >"$2"
}

copy() { # from to [flags]
	env -u PGPASSWORD "$BIN" copy --from "$1" --to "$2" --to-password-file "$WORK/pw" "${@:3}"
}

echo "== Postgres $HOSTPORT, role krg_e2e, databases krg_e2e, krg_fresh and krg_perf"
pw=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
printf '%s\n' "$pw" >"$WORK/pw"
"$PSQL" -v pw="$pw" <<<"SET client_min_messages = warning;
DROP DATABASE IF EXISTS krg_e2e WITH (FORCE); DROP DATABASE IF EXISTS krg_fresh WITH (FORCE); DROP DATABASE IF EXISTS krg_perf WITH (FORCE);
DROP ROLE IF EXISTS krg_e2e; CREATE ROLE krg_e2e LOGIN PASSWORD :'pw';
CREATE DATABASE krg_e2e OWNER krg_e2e; CREATE DATABASE krg_fresh OWNER krg_e2e; CREATE DATABASE krg_perf OWNER krg_e2e;"

batch a even
batch b odd
batch c all
batch d all

echo "== reference: one SQLite collector gets a, b, c and d"
start ref "$WORK/ref.db"
for b in a b c d; do
	post "$port" "$b"
done
stop "$pid" ref
report "$WORK/ref.db" "$WORK/ref.json"

echo "== 1. a and b on SQLite, copy, c and d on Postgres"
start sqlite "$WORK/sqlite.db"
post "$port" a
post "$port" b
stop "$pid" sqlite
copy "$WORK/sqlite.db" "$DB" 2>"$WORK/copy.log" || { cat "$WORK/copy.log" >&2; fail "copy failed"; }
sed 's/^/  /' "$WORK/copy.log"
start pg "$DB" --db-password-file "$WORK/pw"
post "$port" c
post "$port" d
stop "$pid" pg
if grep -q 'belongs to another cluster' "$WORK/pg.log"; then
	fail "the collector on Postgres was refused for its identity"
fi
report "$DB" "$WORK/pg.json" --db-password-file "$WORK/pw"
"$ROOT/hack/lib/report-eq.sh" "$WORK/pg.json" "$WORK/ref.json" || fail "the report from Postgres differs from the uninterrupted SQLite run's"
jq -r '"  equal: \(.window.eventsSeen) events seen, \(.window.eventsCounted) counted, \(.window.webhookBatches.received // 0) batches, \(.window.gaps | length) gaps"' "$WORK/pg.json"
if copy "$WORK/sqlite.db" "$DB" 2>"$WORK/again.log"; then
	fail "a second copy succeeded"
fi
grep -q 'already holds cluster "default"' "$WORK/again.log" || { cat "$WORK/again.log" >&2; fail "the second copy failed for another reason"; }
report "$DB" "$WORK/pg-again.json" --db-password-file "$WORK/pw"
"$ROOT/hack/lib/report-eq.sh" "$WORK/pg-again.json" "$WORK/ref.json" || fail "the refused copy changed the report"
echo "  a second copy is refused: $(sed 's/.*copy: //' "$WORK/again.log")"

echo "== 2. without the copy, c and d alone on a new Postgres database"
start fresh "$(url krg_fresh)" --db-password-file "$WORK/pw"
post "$port" c
post "$port" d
stop "$pid" fresh
report "$(url krg_fresh)" "$WORK/fresh.json" --db-password-file "$WORK/pw"
if "$ROOT/hack/lib/report-eq.sh" "$WORK/fresh.json" "$WORK/ref.json" >/dev/null; then
	fail "the report without the copy equals the reference: the comparison cannot fail"
fi
jq -r '"  differs: \(.window.eventsSeen) events seen, \(.window.eventsCounted) counted"' "$WORK/fresh.json"

echo "== 3. copy 20,000 usage rows and a history of 15,400 objects from SQLite to Postgres"
serve_rbac
jq -c 'select(.stage == "ResponseComplete" and .verb == "get" and .user.username == "system:serviceaccount:kbg-probe:probe"
	and .objectRef.resource == "pods")' "$FIXTURE" | head -1 >"$WORK/template.json"
jq -c 'range(20000) as $i | .auditID = "perf-\($i)" | .objectRef.resource = "res-\($i)"' "$WORK/template.json" >"$WORK/perf.jsonl"
"$BIN" collect --mode file --audit-log "$WORK/perf.jsonl" --follow=false --kubeconfig "$WORK/kubeconfig" --cluster-uid perf --cluster perf \
	--metrics-listen "" --db "$WORK/perf.db" >"$WORK/perf-collect.log" 2>&1 || { cat "$WORK/perf-collect.log" >&2; fail "collect of the perf events failed"; }
/usr/bin/time -f '%e %M' -o "$WORK/time" env -u PGPASSWORD "$BIN" copy --from "$WORK/perf.db" --to "$(url krg_perf)" \
	--to-password-file "$WORK/pw" --cluster perf 2>"$WORK/perf-copy.log" || { cat "$WORK/perf-copy.log" >&2; fail "copy of the perf cluster failed"; }
rows=$("$PSQL" -d krg_perf -tA <<<"SELECT count(*) FROM usage WHERE cluster = 'perf'")
[[ $rows == 20000 ]] || { cat "$WORK/perf-copy.log" >&2; fail "Postgres holds $rows usage rows of the perf cluster, want 20000"; }
# The row of the history, its body as a digest: the size of the body, since
# when it goes back, and what it holds.
kept=$(python3 -c 'import hashlib, sqlite3, sys
row = sqlite3.connect(sys.argv[1]).execute("SELECT length(body), from_at, unbroken_at, body FROM history").fetchone()
print(*row[:3], hashlib.sha256(row[3]).hexdigest(), sep="|")' "$WORK/perf.db")
sed 's/^/  /' "$WORK/perf-copy.log"
read -r seconds kib <"$WORK/time"
mib=$(awk -v k="$kib" 'BEGIN { printf "%.1f", k / 1024 }')
echo "  20,000 rows and a history of ${kept%%|*} bytes in ${seconds}s, peak memory ${mib} MiB (fails above ${COPY_MAX_SECONDS}s or ${COPY_MAX_MIB} MiB)"
awk -v s="$seconds" -v m="$mib" -v ms="$COPY_MAX_SECONDS" -v mm="$COPY_MAX_MIB" 'BEGIN { exit !(s <= ms && m <= mm) }' ||
	fail "the copy took ${seconds}s and ${mib} MiB"

echo "== 4. the collector goes on with the history on Postgres"
first_read rbac-fresh "$(url krg_fresh)"
[[ $result == folded ]] || fail "without the copy the first read is ${result:-not counted}, want folded: the check cannot fail"
first_read rbac-pg "$(url krg_perf)"
[[ $result == unchanged ]] || fail "after the copy the first read is ${result:-not counted}, want unchanged"
got=$("$PSQL" -d krg_perf -tA <<<"SELECT length(body), from_at, unbroken_at, encode(sha256(body), 'hex') FROM history WHERE cluster = 'perf'")
[[ $got == "$kept" ]] || fail "the history on Postgres is $got, on SQLite $kept"
echo "  the first read on Postgres is unchanged, and folded without the copy"
echo "e2e-copy: PASS"
