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
#
# Before each webhook mode installs the chart, it waits RETRY_HORIZON (110s)
# after demo_setup, so no batch the API server retries holds an event older
# than demo/excess.
#
# MODES selects the modes (default "file webhook"). KEEP_REPORTS=<dir> copies
# each mode's JSON report there.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUNTIME=${RUNTIME:-k3d}
CLUSTER=${CLUSTER:-krg-k3s}
CTX=${CTX:-$RUNTIME-$CLUSTER}
IMAGE=${IMAGE:-kuberbacguard:e2e}
MODES=${MODES:-file webhook}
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

collector_pod() {
	k -n "$NS" wait --for=condition=Ready pod -l app.kubernetes.io/instance=$RELEASE --timeout=120s >/dev/null
	k -n "$NS" get pod -l app.kubernetes.io/instance=$RELEASE -o jsonpath='{.items[0].metadata.name}'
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
	k -n "$NS" exec "$1" -- kuberbacguard report --db /data/kuberbacguard.db --cluster "$CLUSTER" --format "$2"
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

# container_memory prints a container's current and peak memory from its
# cgroup on the server node.
container_memory() { # pod, container
	local id
	id=$(k -n "$NS" get pod "$1" -o jsonpath="{.status.containerStatuses[?(@.name==\"$2\")].containerID}")
	id=${id#*://}
	docker exec "$NODE" sh -c \
		'd=$(find /sys/fs/cgroup -type d -name "*$1*" | head -1); echo "$(( $(cat "$d/memory.current") / 1048576 )) MiB now, $(( $(cat "$d/memory.peak") / 1048576 )) MiB peak"' \
		_ "$id" 2>/dev/null || echo unavailable
}

# check_ui fetches the view from the UI container through a port-forward.
check_ui() { # pod
	local pf failures=0
	step "fetching /api/v1/view from the UI container through a port-forward"
	k -n "$NS" port-forward "pod/$1" "$UI_PORT:8080" >"$WORK/port-forward.log" 2>&1 &
	pf=$!
	for _ in $(seq 1 50); do
		curl -s -o /dev/null "http://localhost:$UI_PORT/" && break
		sleep 0.2
	done
	ui_check "http://localhost:$UI_PORT" "$WORK/file/report.json" none || failures=$?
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
	check_ui "$pod" || failures=$((failures + $?))
	return "$failures"
}

# settle_retries waits until RETRY_HORIZON seconds after demo_setup. The API
# server retries a batch it failed to send, here to a webhook nobody served
# during the mode before, about five times over 80 seconds. A collector that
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
	"run_$mode" || failures=$?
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
