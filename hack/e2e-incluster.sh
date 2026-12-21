#!/usr/bin/env bash
# In-cluster end-to-end check on the k3d cluster from `make k3s-up`, or with
# RUNTIME=kind the kind cluster from `make kind-incluster-up`. It builds the
# image, imports it into the cluster and, for each mode, installs the chart,
# runs the demo/excess scenario in hack/lib/demo.sh, runs `report` inside the
# collector pod and asserts the phase 1 pass predicate.
#
# file: the DaemonSet tails /var/log/kubernetes/audit.log on the server node.
#   The collector pod is stopped mid-run, the scenario's get and watch happen
#   while it is down, and the restarted pod must pick them up from its cursor.
#   The UI container runs next to it (auth none): through a port-forward its
#   view must read demo/excess as the report does, and its peak memory is
#   printed.
# webhook: the API server posts to the chart's NodePort on 127.0.0.1 over TLS,
#   with the kubeconfig and certificates written by hack/k3s/webhook-certs.sh.
#   The chart's NetworkPolicy is on, admitting only the nodes' addresses to
#   the webhook and nobody to metrics; a pod must not reach either port.
# webhook-ha: the same API server posts to two collectors that share one
#   Postgres pod in the namespace. Postgres serves TLS, which the collectors
#   verify (verify-full) with the CA the chart mounts from a Secret, and the
#   password reaches them as a mounted file. The UI runs as its own
#   Deployment. The collector the API server is sending to is deleted while
#   the scenario's watch is open. The report from Postgres must pass the
#   predicate with no gap, count each of demo/excess's requests at least as
#   often as file mode's single collector did, and the API server must give
#   up on no event. Each collector's flush p99, 429
#   answers and peak memory must stay within docs/plan.md 6.11's bounds, with
#   webhook mode on SQLite as the baseline for 429 answers when it ran first.
#
# Before each webhook mode installs the chart, it waits RETRY_HORIZON (110s)
# after demo_setup, so no batch the API server retries holds an event older
# than demo/excess.
#
# MODES selects the modes (default "file webhook webhook-ha"). KEEP_REPORTS=<dir>
# copies each mode's JSON report there.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUNTIME=${RUNTIME:-k3d}
CLUSTER=${CLUSTER:-krg-k3s}
CTX=${CTX:-$RUNTIME-$CLUSTER}
IMAGE=${IMAGE:-kuberbacguard:e2e}
PG_IMAGE=${PG_IMAGE:-postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579}
MODES=${MODES:-file webhook webhook-ha}
case $RUNTIME in
k3d) NODE=k3d-$CLUSTER-server-0 SYSTEM_DEPLOYMENT=${SYSTEM_DEPLOYMENT:-traefik} ;;
kind) NODE=$CLUSTER-control-plane SYSTEM_DEPLOYMENT=${SYSTEM_DEPLOYMENT:-coredns} ;;
*) echo "e2e: RUNTIME must be k3d or kind" >&2 && exit 1 ;;
esac
export SYSTEM_DEPLOYMENT
WEBHOOK_DIR=${WEBHOOK_DIR:-$ROOT/.k3s-webhook}
NS=kuberbacguard
RELEASE=kbg
NAME=$RELEASE-kuberbacguard
WORK=$(mktemp -d)
UI_PORT=${UI_PORT:-18090}
DB_ARGS=(--db /data/kuberbacguard.db)
# Bounds of docs/plan.md 6.11: flush p99 and the collector's peak memory.
MAX_FLUSH_P99_MS=250
MAX_PEAK_MIB=48
# shellcheck source=lib/demo.sh
source "$ROOT/hack/lib/demo.sh"
# shellcheck source=lib/ui.sh
source "$ROOT/hack/lib/ui.sh"

h() { helm --kube-context "$CTX" "$@"; }

cleanup() {
	status=$?
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		k -n "$NS" logs -l app.kubernetes.io/instance=$RELEASE --all-containers --tail=50 --prefix >"$WORK/collector-tail.log" 2>&1 || true
		echo "e2e: FAIL, artifacts and the collector's last log lines kept in $WORK" >&2
	fi
}
trap cleanup EXIT

uninstall() {
	h uninstall "$RELEASE" -n "$NS" --wait --ignore-not-found >/dev/null
	k delete namespace "$NS" --ignore-not-found --wait=true >/dev/null
}

install() { # mode, extra helm args...
	local mode=$1
	shift
	step "installing the chart in $mode mode"
	h install "$RELEASE" "$ROOT/charts/kuberbacguard" -n "$NS" --create-namespace \
		--set mode="$mode" --set cluster="$CLUSTER" \
		--set image.repository="${IMAGE%:*}" --set image.tag="${IMAGE##*:}" --set image.pullPolicy=Never \
		--set flushInterval=1s "$@" --wait --timeout 3m >/dev/null
}

# The collector pods: the UI's own Deployment, with Postgres, has another name.
COLLECTORS=app.kubernetes.io/name=kuberbacguard,app.kubernetes.io/instance=$RELEASE

collector_pod() {
	k -n "$NS" wait --for=condition=Ready pod -l "$COLLECTORS" --timeout=120s >/dev/null
	k -n "$NS" get pod -l "$COLLECTORS" -o jsonpath='{.items[0].metadata.name}'
}

wait_log() { # pod, pattern
	for _ in $(seq 1 60); do
		grep -q "$2" <<<"$(k -n "$NS" logs "$1" 2>/dev/null)" && return 0
		sleep 1
	done
	echo "e2e: $1 never logged '$2'" >&2
	k -n "$NS" logs "$1" >&2 || true
	return 1
}

report() { # pod, format
	k -n "$NS" exec "$1" -- kuberbacguard report "${DB_ARGS[@]}" --cluster "$CLUSTER" --format "$2"
}

# assert_report polls `report` inside the pod until the predicate holds (the
# last events may still be on their way), then prints the checks.
assert_report() { # mode, pod
	local dir=$WORK/$1 failures=0
	mkdir -p "$dir"
	step "running report inside $2 until the pass predicate holds"
	for _ in $(seq 1 30); do
		if report "$2" json >"$dir/report.json" 2>"$dir/report.err" && demo_check "$dir/report.json" >/dev/null; then
			break
		fi
		sleep 2
	done
	report "$2" markdown >"$dir/report.md"
	demo_check "$dir/report.json" || failures=$?
	local gaps
	gaps=$(jq -c '.window.gaps // []' "$dir/report.json")
	printf '  %-6s %-36s %s\n' "$([[ $gaps == "[]" ]] && echo PASS || echo FAIL)" "no gaps in the window" "$gaps"
	[[ $gaps == "[]" ]] || failures=$((failures + 1))
	if [[ -n ${KEEP_REPORTS:-} ]]; then cp "$dir/report.json" "$KEEP_REPORTS/$1-report.json"; fi
	jq -c '{window: (.window | {eventsSeen, eventsCounted, eventsDenied, sources, gaps, webhookBatches})}' "$dir/report.json" | sed 's/^/  /'
	echo
	demo_markdown "$dir/report.md"
	return "$failures"
}

# cgroup_mib prints a container's memory.current or memory.peak in MiB, from
# its cgroup on the server node.
cgroup_mib() { # pod, container, file
	local id
	id=$(k -n "$NS" get pod "$1" -o jsonpath="{.status.containerStatuses[?(@.name==\"$2\")].containerID}")
	id=${id#*://}
	docker exec "$NODE" sh -c 'd=$(find /sys/fs/cgroup -type d -name "*$1*" | head -1); echo $(( $(cat "$d/$2") / 1048576 ))' \
		_ "$id" "$3" 2>/dev/null
}

container_memory() { # pod, container
	local now peak
	if now=$(cgroup_mib "$1" "$2" memory.current) && peak=$(cgroup_mib "$1" "$2" memory.peak); then
		echo "$now MiB now, $peak MiB peak"
	else
		echo unavailable
	fi
}

# check_ui fetches the view from the UI container through a port-forward.
check_ui() { # pod, mode whose report the view must match
	local pf failures=0
	step "fetching /api/v1/view from the UI container through a port-forward"
	k -n "$NS" port-forward "pod/$1" "$UI_PORT:8080" >"$WORK/port-forward.log" 2>&1 &
	pf=$!
	for _ in $(seq 1 50); do
		curl -s -o /dev/null "http://localhost:$UI_PORT/" && break
		sleep 0.2
	done
	ui_check "http://localhost:$UI_PORT" "$WORK/$2/report.json" none || failures=$?
	kill "$pf" 2>/dev/null || true
	wait "$pf" 2>/dev/null || true
	echo "  ui container memory: $(container_memory "$1" ui); restarts: $(k -n "$NS" get pod "$1" \
		-o jsonpath='{.status.containerStatuses[?(@.name=="ui")].restartCount}')"
	return "$failures"
}

metric() { # name with labels; prints its value from the collector's /metrics
	k get --raw "/api/v1/namespaces/$NS/services/http:$NAME-metrics:9090/proxy/metrics" |
		awk -v m="$1" '$1 == m {print $2}'
}

pod_metric() { # pod, name with labels; prints its value from that pod's /metrics, 0 when absent
	k get --raw "/api/v1/namespaces/$NS/pods/http:$1:9090/proxy/metrics" |
		awk -v m="$2" '$1 == m {v = $2} END {print v + 0}'
}

# flush_p99 prints a collector's 99th percentile flush in ms, interpolated in
# its histogram bucket as Prometheus's histogram_quantile does, then the
# bucket's upper edge: the buckets end at 64 and 256 ms, so the edge alone
# cannot hold a 250 ms bound. "0 0" with no flush.
flush_p99() { # pod
	k get --raw "/api/v1/namespaces/$NS/pods/http:$1:9090/proxy/metrics" | awk '
		/^kuberbacguard_flush_duration_seconds_bucket/ {
			match($0, /le="[^"]*"/); n++; le[n] = substr($0, RSTART + 4, RLENGTH - 5); c[n] = $2
		}
		/^kuberbacguard_flush_duration_seconds_count/ { total = $2 }
		END {
			if (!total) { print 0, 0; exit }
			r = 0.99 * total
			for (i = 1; i < n; i++) if (c[i] >= r) break
			if (le[i] == "+Inf") { print "inf", "inf"; exit }
			lo = i > 1 ? le[i - 1] : 0; below = i > 1 ? c[i - 1] : 0
			printf "%d %d\n", (lo + (le[i] - lo) * (r - below) / (c[i] - below)) * 1000 + 0.5, le[i] * 1000
		}'
}

# collector_perf prints a collector's flushes, flush p99, 429 answers and peak
# memory, and appends "pod p99 bucket 429s peak" to PERF ("?" when unread).
PERF=()
collector_perf() { # pod
	local flushes p99 bucket throttled peak
	flushes=$(pod_metric "$1" 'kuberbacguard_flush_total{result="ok"}')
	read -r p99 bucket <<<"$(flush_p99 "$1")" || true
	throttled=$(pod_metric "$1" 'kuberbacguard_webhook_batches_total{code="429"}')
	peak=$(cgroup_mib "$1" collect memory.peak || true)
	PERF+=("$1 ${p99:-?} ${bucket:-?} $throttled ${peak:-?}")
	echo "  $1: $flushes flushes, p99 ${p99:-?} ms (bucket <= ${bucket:-?} ms), $throttled answered 429, peak memory ${peak:-?} MiB"
}

# audit_errors prints how many events the API server gave up sending to the
# webhook since it started.
audit_errors() {
	k get --raw /metrics | awk '$1 == "apiserver_audit_error_total{plugin=\"webhook\"}" {v = $2} END {print v + 0}'
}

run_file() {
	install file --set file.start=end --set file.pollInterval=200ms --set ui.enabled=true
	local pod
	pod=$(collector_pod)
	wait_log "$pod" "reading audit.log from offset"
	k -n "$NS" logs "$pod" | grep -E "reading|collecting" | sed 's/^/  /'

	step "acting as system:serviceaccount:demo:excess: list"
	demo_kubeconfig
	demo_list
	sleep 2

	step "stopping the collector pod $pod"
	k -n "$NS" patch daemonset "$NAME" --type merge \
		-p '{"spec":{"template":{"spec":{"nodeSelector":{"kuberbacguard.io/e2e-paused":"true"}}}}}' >/dev/null
	k -n "$NS" wait --for=delete "pod/$pod" --timeout=90s >/dev/null
	[[ -z $(k -n "$NS" get pod -l app.kubernetes.io/instance=$RELEASE -o name) ]] ||
		{ echo "e2e: a collector pod is still running" >&2; return 1; }

	# The watch is issued only while no collector runs, so `watch pods` Used
	# proves the restarted pod resumed from its saved cursor.
	step "acting while no collector runs: get, watch"
	demo_get
	demo_watch

	step "starting the collector again"
	k -n "$NS" patch daemonset "$NAME" --type json -p '[{"op":"remove","path":"/spec/template/spec/nodeSelector"}]' >/dev/null
	k -n "$NS" rollout status "daemonset/$NAME" --timeout=120s >/dev/null
	pod=$(collector_pod)
	wait_log "$pod" "reading audit.log from offset"
	k -n "$NS" logs "$pod" | grep -E "reading|rotated|gap" | sed 's/^/  /'

	step "acting: exec"
	demo_exec
	demo_apply

	local failures=0
	assert_report file "$pod" || failures=$?
	check_ui "$pod" file || failures=$((failures + $?))
	return "$failures"
}

# settle_retries waits until RETRY_HORIZON seconds after demo_setup. The API
# server retries a batch it failed to send, here to a webhook nobody served
# during the mode before, five times over about 90 seconds. A collector that
# started sooner would receive events from before demo/excess's RoleBinding
# existed, its window would start before the binding, and the binding's
# unused grants would read Unobservable, not Unused.
RETRY_HORIZON=${RETRY_HORIZON:-110}
settle_retries() {
	local wait=$((DEMO_AT + RETRY_HORIZON - $(date +%s)))
	if [[ $wait -gt 0 ]]; then
		step "waiting ${wait}s for the API server's retries of batches older than demo/excess to end"
		sleep "$wait"
	fi
}

run_webhook() {
	[[ -s $WEBHOOK_DIR/tls.crt && -s $WEBHOOK_DIR/apiserver/kubeconfig ]] ||
		{ echo "e2e: $WEBHOOK_DIR missing; recreate the cluster with make k3s-down k3s-up" >&2; return 1; }
	k create namespace "$NS" >/dev/null
	k -n "$NS" create secret tls kbg-webhook-tls --cert="$WEBHOOK_DIR/tls.crt" --key="$WEBHOOK_DIR/tls.key" >/dev/null
	local policy=(--set networkPolicy.enabled=true) i=0 ip
	for ip in $(k get nodes -o jsonpath='{.items[*].status.addresses[?(@.type=="InternalIP")].address}'); do
		policy+=(--set "networkPolicy.webhookFrom[$i].ipBlock.cidr=$ip/32")
		i=$((i + 1))
	done
	settle_retries
	install webhook --set webhook.tls.secretName=kbg-webhook-tls --set webhook.service.nodePort=30443 "${policy[@]}"
	local pod
	pod=$(collector_pod)
	wait_log "$pod" "receiving audit webhook batches"
	k -n "$NS" logs "$pod" | grep -E "receiving|collecting" | sed 's/^/  /'

	step "waiting for the API server to deliver through 127.0.0.1:30443"
	local delivered=""
	for _ in $(seq 1 90); do
		delivered=$(metric 'kuberbacguard_webhook_batches_total{code="200"}')
		[[ -n $delivered && $delivered != 0 ]] && break
		sleep 1
	done
	[[ -n $delivered && $delivered != 0 ]] || { echo "e2e: no batch was delivered" >&2; return 1; }
	echo "  batches acknowledged so far: $delivered"

	step "acting as system:serviceaccount:demo:excess: list, get, watch, exec"
	demo_kubeconfig
	demo_list
	demo_get
	demo_watch
	demo_exec
	demo_apply

	local failures=0 pod_ip blocked
	pod_ip=$(k -n "$NS" get pod "$pod" -o jsonpath='{.status.podIP}')
	blocked=$(k -n demo exec target -- sh -c "for p in 8443 9090; do nc -z -w 3 $pod_ip \$p && echo open || echo blocked; done" | tr '\n' ' ')
	printf '  %-6s %-36s %s\n' "$([[ $blocked == "blocked blocked " ]] && echo PASS || echo FAIL)" "a pod cannot reach webhook, metrics" "$blocked"
	[[ $blocked == "blocked blocked " ]] || failures=$((failures + 1))
	assert_report webhook "$pod" || failures=$((failures + $?))
	local rejected failed
	rejected=$(jq '.window.webhookBatches.rejected // 0' "$WORK/webhook/report.json")
	failed=$(metric 'kuberbacguard_webhook_batches_total{code="500"}')
	printf '  %-6s %-36s %s\n' "$([[ $rejected == 0 ]] && echo PASS || echo FAIL)" "no rejected batches" "$rejected"
	[[ $rejected == 0 ]] || failures=$((failures + 1))
	echo "  metrics: $(metric 'kuberbacguard_webhook_batches_total{code="200"}') batches answered 200, ${failed:-0} answered 500," \
		"$(metric 'kuberbacguard_webhook_batches_total{code="429"}' | grep . || echo 0) answered 429," \
		"$(metric 'kuberbacguard_events_total{result="counted"}') events counted"
	step "one collector on SQLite, the baseline of webhook-ha"
	collector_perf "$pod"
	BASELINE_429=$(pod_metric "$pod" 'kuberbacguard_webhook_batches_total{code="429"}')
	return "$failures"
}

# postgres_setup starts one Postgres pod in $NS that serves TLS with a
# certificate for its Service name, and writes the Secrets the chart mounts:
# kbg-db (the password) and kbg-db-ca (the CA that signed the certificate).
postgres_setup() {
	local dir=$WORK/pg host=kbg-postgres.$NS.svc
	mkdir -p "$dir"
	openssl ecparam -name prime256v1 -genkey -noout -out "$dir/ca.key"
	openssl req -x509 -new -key "$dir/ca.key" -subj "/CN=kuberbacguard-e2e-postgres-ca" -days 1 -out "$dir/ca.crt"
	openssl ecparam -name prime256v1 -genkey -noout -out "$dir/tls.key"
	openssl req -new -key "$dir/tls.key" -subj "/CN=$host" -out "$dir/tls.csr"
	printf 'subjectAltName=DNS:%s,DNS:%s.cluster.local\nextendedKeyUsage=serverAuth\n' "$host" "$host" >"$dir/tls.ext"
	openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
		-days 1 -extfile "$dir/tls.ext" -out "$dir/tls.crt" 2>/dev/null
	openssl rand -hex 16 >"$dir/password"
	k -n "$NS" create secret tls kbg-postgres-tls --cert="$dir/tls.crt" --key="$dir/tls.key" >/dev/null
	k -n "$NS" create secret generic kbg-db --from-file=password="$dir/password" >/dev/null
	k -n "$NS" create secret generic kbg-db-ca --from-file=ca.crt="$dir/ca.crt" >/dev/null
	k -n "$NS" apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: kbg-postgres}
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector: {matchLabels: {app: kbg-postgres}}
  template:
    metadata: {labels: {app: kbg-postgres}}
    spec:
      # Postgres reads a key that root owns only with mode 0640 or less: the
      # Secret's files are root's, in group postgres (999).
      securityContext: {fsGroup: 999}
      containers:
      - name: postgres
        image: $PG_IMAGE
        imagePullPolicy: IfNotPresent
        args: [-c, ssl=on, -c, ssl_cert_file=/tls/tls.crt, -c, ssl_key_file=/tls/tls.key]
        env:
        - {name: POSTGRES_USER, value: kuberbacguard}
        - {name: POSTGRES_DB, value: kuberbacguard}
        - {name: POSTGRES_PASSWORD_FILE, value: /secrets/password}
        ports: [{containerPort: 5432}]
        readinessProbe:
          exec: {command: [pg_isready, -h, 127.0.0.1, -U, kuberbacguard]}
          periodSeconds: 2
        volumeMounts:
        - {name: tls, mountPath: /tls, readOnly: true}
        - {name: password, mountPath: /secrets, readOnly: true}
        - {name: data, mountPath: /var/lib/postgresql}
      volumes:
      - {name: tls, secret: {secretName: kbg-postgres-tls, defaultMode: 416}}
      - {name: password, secret: {secretName: kbg-db}}
      - {name: data, emptyDir: {}}
---
apiVersion: v1
kind: Service
metadata: {name: kbg-postgres}
spec:
  selector: {app: kbg-postgres}
  ports: [{port: 5432}]
EOF
	k -n "$NS" rollout status deployment/kbg-postgres --timeout=180s >/dev/null
}

# busy_collector prints the collector whose count of batches answered 200
# grows over three seconds: the one the API server is sending to.
busy_collector() { # pods...
	local p busy=$1 i=0 before=()
	for p in "$@"; do before+=("$(pod_metric "$p" 'kuberbacguard_webhook_batches_total{code="200"}')"); done
	sleep 3
	for p in "$@"; do
		if awk -v a="${before[$i]}" -v b="$(pod_metric "$p" 'kuberbacguard_webhook_batches_total{code="200"}')" 'BEGIN { exit !(b > a) }'; then
			busy=$p
		fi
		i=$((i + 1))
	done
	echo "$busy"
}

# verdict prints PASS or FAIL for a check by the status of its command.
verdict() { # description, value, command...
	local d=$1 v=$2
	shift 2
	if "$@"; then
		printf '  PASS  %-36s %s\n' "$d" "$v"
	else
		printf '  FAIL  %-36s %s\n' "$d" "$v"
		return 1
	fi
}

run_webhook_ha() {
	[[ -s $WEBHOOK_DIR/tls.crt && -s $WEBHOOK_DIR/apiserver/kubeconfig ]] ||
		{ echo "e2e: $WEBHOOK_DIR missing; recreate the cluster" >&2; return 1; }
	k create namespace "$NS" >/dev/null
	k -n "$NS" create secret tls kbg-webhook-tls --cert="$WEBHOOK_DIR/tls.crt" --key="$WEBHOOK_DIR/tls.key" >/dev/null
	step "starting Postgres with TLS in $NS"
	postgres_setup
	local url=postgres://kuberbacguard@kbg-postgres.$NS.svc:5432/kuberbacguard
	DB_ARGS=(--db "$url" --db-password-file /etc/kuberbacguard/db/password)
	settle_retries
	install webhook --set webhook.tls.secretName=kbg-webhook-tls --set webhook.service.nodePort=30443 \
		--set webhook.replicas=2 --set database.url="$url" --set database.passwordSecret.name=kbg-db \
		--set database.caSecret.name=kbg-db-ca --set ui.enabled=true
	collector_pod >/dev/null
	local pods pod
	read -ra pods <<<"$(k -n "$NS" get pod -l "$COLLECTORS" -o jsonpath='{.items[*].metadata.name}')"
	[[ ${#pods[@]} -eq 2 ]] || { echo "e2e: ${#pods[@]} collector pods, want 2" >&2; return 1; }
	for pod in "${pods[@]}"; do
		wait_log "$pod" "receiving audit webhook batches"
		k -n "$NS" logs "$pod" | grep -E "collecting|UID" | sed "s/^/  $pod: /"
	done

	step "waiting for the API server to deliver through 127.0.0.1:30443"
	local delivered=0
	for _ in $(seq 1 90); do
		delivered=$(for pod in "${pods[@]}"; do pod_metric "$pod" 'kuberbacguard_webhook_batches_total{code="200"}'; done | awk '{s += $1} END {print s + 0}')
		[[ $delivered != 0 ]] && break
		sleep 1
	done
	[[ $delivered != 0 ]] || { echo "e2e: no batch was delivered" >&2; return 1; }
	# Once a collector answers, the API server's retries of batches sent
	# before the install succeed; any later give-up is this run's.
	local errors_before
	errors_before=$(audit_errors)
	echo "  batches acknowledged so far: $delivered; events the API server gave up on before: $errors_before"

	step "acting as system:serviceaccount:demo:excess: list, get, then a watch"
	demo_kubeconfig
	demo_list
	demo_get
	kubectl --kubeconfig="$WORK/excess.kubeconfig" --cache-dir="$WORK/kube-cache" get pods -w >/dev/null 2>&1 &
	local watch=$! busy
	busy=$(busy_collector "${pods[@]}")
	step "deleting collector $busy, which the API server sends to, while the watch is open"
	collector_perf "$busy"
	k -n "$NS" delete pod "$busy" --wait=false >/dev/null
	sleep 3
	kill "$watch" 2>/dev/null || true
	wait "$watch" 2>/dev/null || true
	step "acting: exec, apply"
	demo_exec
	demo_apply
	k -n "$NS" wait --for=delete "pod/$busy" --timeout=120s >/dev/null
	k -n "$NS" rollout status "deployment/$NAME" --timeout=180s >/dev/null
	read -ra pods <<<"$(k -n "$NS" get pod -l "$COLLECTORS" -o jsonpath='{.items[*].metadata.name}')"
	echo "  collectors now: ${pods[*]}"

	local failures=0 rejected errors
	assert_report webhook-ha "${pods[0]}" || failures=$?
	rejected=$(jq '.window.webhookBatches.rejected // 0' "$WORK/webhook-ha/report.json")
	verdict "no rejected batches" "$rejected" test "$rejected" = 0 || failures=$((failures + 1))
	errors=$(($(audit_errors) - errors_before))
	verdict "the API server gave up on no event" "$errors" test "$errors" = 0 || failures=$((failures + 1))
	# The scenario is file mode's, which one collector counted: every count
	# must be at least as high. A request whose stages reached both replicas,
	# such as the watch, counts twice.
	local counts='def counts: [.subjects[] | select(.subject.name == "excess") | .bindings[].rules[].permissions[]
		| select(.verdict == "Used") | {(.verb + " " + .resource): .count}] | add;'
	jq -c "$counts counts" "$WORK/webhook-ha/report.json" | sed 's/^/  demo\/excess counts: /'
	if [[ -s $WORK/file/report.json ]]; then
		local lost
		lost=$(jq -nc --slurpfile one "$WORK/file/report.json" --slurpfile ha "$WORK/webhook-ha/report.json" \
			"$counts"' ($one[0] | counts) as $a | ($ha[0] | counts) as $b | [$a | to_entries[] | select(($b[.key] // 0) < .value) | .key]')
		verdict "no request lost against file mode" "$lost, file mode: $(jq -c "$counts counts" "$WORK/file/report.json")" \
			test "$lost" = "[]" || failures=$((failures + 1))
	fi

	local ui
	ui=$(k -n "$NS" get pod -l "app.kubernetes.io/name=kuberbacguard-ui,app.kubernetes.io/instance=$RELEASE" -o jsonpath='{.items[0].metadata.name}')
	check_ui "$ui" webhook-ha || failures=$((failures + $?))

	step "flush time, 429 answers and peak memory of each collector"
	for pod in "${pods[@]}"; do collector_perf "$pod"; done
	local row name p99 bucket throttled peak
	for row in "${PERF[@]}"; do
		read -r name p99 bucket throttled peak <<<"$row"
		[[ $name == "$busy" || " ${pods[*]} " == *" $name "* ]] || continue
		verdict "$name flush p99" "$p99 ms, bucket <= $bucket ms (bound $MAX_FLUSH_P99_MS)" \
			awk -v p="$p99" -v m="$MAX_FLUSH_P99_MS" 'BEGIN { exit !(p ~ /^[0-9.]+$/ && p + 0 <= m) }' || failures=$((failures + 1))
		verdict "$name 429 answers" "$throttled (baseline ${BASELINE_429:-0})" test "$throttled" -le "${BASELINE_429:-0}" ||
			failures=$((failures + 1))
		verdict "$name peak memory" "$peak MiB (bound $MAX_PEAK_MIB)" \
			awk -v p="$peak" -v m="$MAX_PEAK_MIB" 'BEGIN { exit !(p ~ /^[0-9]+$/ && p + 0 <= m) }' || failures=$((failures + 1))
	done
	return "$failures"
}

command -v "$RUNTIME" >/dev/null || { echo "e2e: $RUNTIME missing" >&2; exit 1; }
if [[ $RUNTIME == k3d ]]; then
	k3d cluster get "$CLUSTER" >/dev/null 2>&1 || { echo "e2e: cluster $CLUSTER missing, run make k3s-up" >&2; exit 1; }
else
	grep -qx "$CLUSTER" <<<"$(kind get clusters 2>/dev/null)" || { echo "e2e: cluster $CLUSTER missing, run make kind-incluster-up" >&2; exit 1; }
fi
step "building $IMAGE"
docker build -q -t "$IMAGE" "$ROOT" >/dev/null
step "importing $IMAGE into $CLUSTER"
if [[ $RUNTIME == k3d ]]; then
	k3d image import "$IMAGE" -c "$CLUSTER" >/dev/null 2>&1
else
	kind load docker-image "$IMAGE" --name "$CLUSTER" >/dev/null 2>&1
fi

results=()
total=0
for mode in $MODES; do
	echo
	step "=== $mode mode ==="
	uninstall
	demo_setup
	DEMO_AT=$(date +%s)
	failures=0
	"run_${mode//-/_}" || failures=$?
	if [[ $failures -eq 0 ]]; then
		results+=("$mode: PASS")
		uninstall
	else
		results+=("$mode: FAIL ($failures)")
		total=$((total + 1))
		k -n "$NS" logs -l app.kubernetes.io/instance=$RELEASE --all-containers --tail=50 >"$WORK/$mode-collector.log" 2>&1 || true
		uninstall
	fi
done

echo
for r in "${results[@]}"; do echo "e2e: $r"; done
if [[ $total -ne 0 ]]; then
	exit 1
fi
echo "e2e: PASS"
