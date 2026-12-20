#!/usr/bin/env bash
# Runs `kuberbacguard serve` on the host against a copy of a database written
# by hack/e2e.sh (KEEP_DB), reading the live cluster, and checks
# /api/v1/view with auth none, then basic. The view must resolve
# kube-system/traefik to a Deployment and read demo/excess exactly as
# `report` does.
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

start_serve() { # serve flags...
	"$BIN" serve --db "$WORK/kbg.db" --cluster "$CLUSTER" --context "$CTX" \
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

[[ -x $BIN ]] || { echo "e2e-ui: $BIN missing, run make build" >&2; exit 1; }
cp "$DB" "$WORK/kbg.db"
"$BIN" report --db "$WORK/kbg.db" --cluster "$CLUSTER" --context "$CTX" --format json --out "$WORK/report.json"
failures=0
url=http://127.0.0.1:$PORT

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
