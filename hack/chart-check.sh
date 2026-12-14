#!/usr/bin/env bash
# Lints and renders the chart in both modes and checks the rendered RBAC.
set -euo pipefail

CHART=$(cd "$(dirname "$0")/.." && pwd)/charts/kuberbacguard
failures=0
check() { # description, command...
	local d=$1
	shift
	if "$@"; then
		echo "  PASS  $d"
	else
		echo "  FAIL  $d"
		failures=$((failures + 1))
	fi
}

values() {
	case $1 in
	file) echo "--set mode=file" ;;
	webhook-tls) echo "--set mode=webhook --set webhook.tls.secretName=kbg-webhook-tls" ;;
	webhook-http) echo "--set mode=webhook --set webhook.insecureHTTP=true" ;;
	esac
}
for name in file webhook-tls webhook-http; do
	# shellcheck disable=SC2046
	check "helm lint $name" helm lint --quiet "$CHART" $(values "$name")
	# shellcheck disable=SC2046
	out=$(helm template kbg "$CHART" --namespace kuberbacguard $(values "$name"))
	rules=$(yq -o=json -I=0 'select(.kind == "ClusterRole") | .rules' <<<"$out")
	check "$name ClusterRole is read-only RBAC" \
		test "$rules" = '[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles","clusterroles","rolebindings","clusterrolebindings"],"verbs":["get","list","watch"]}]'
	kinds=$(yq -N '.kind' <<<"$out" | sort | tr '\n' ' ')
	case $name in
	file) want="ClusterRole ClusterRoleBinding DaemonSet PersistentVolumeClaim Service ServiceAccount " ;;
	*) want="ClusterRole ClusterRoleBinding Deployment PersistentVolumeClaim Service Service ServiceAccount " ;;
	esac
	check "$name renders $want" test "$kinds" = "$want"
done

file=$(helm template kbg "$CHART" --set mode=file)
check "file mode mounts the audit log directory read-only" \
	test "$(yq 'select(.kind == "DaemonSet") | .spec.template.spec.containers[0].volumeMounts[] | select(.name == "audit") | .readOnly' <<<"$file")" = true
check "file mode reads /var/log/kubernetes/audit.log" \
	test "$(yq 'select(.kind == "DaemonSet") | .spec.template.spec.containers[0].args[] | select(. == "--audit-log=*")' <<<"$file")" = --audit-log=/var/log/kubernetes/audit.log
hook=$(helm template kbg "$CHART" --set mode=webhook --set webhook.tls.secretName=s)
check "webhook mode is one replica" test "$(yq 'select(.kind == "Deployment") | .spec.replicas' <<<"$hook")" = 1
check "webhook NodePort is 30443" \
	test "$(yq 'select(.kind == "Service" and .spec.type == "NodePort") | .spec.ports[0].nodePort' <<<"$hook")" = 30443
check "webhook without TLS or insecureHTTP is refused" \
	bash -c "! helm template kbg '$CHART' --set mode=webhook >/dev/null 2>&1"
check "an unknown mode is refused" bash -c "! helm template kbg '$CHART' --set mode=both >/dev/null 2>&1"

if [[ $failures -ne 0 ]]; then
	echo "chart-check: $failures check(s) failed"
	exit 1
fi
echo "chart-check: PASS"
