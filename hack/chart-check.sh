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

# NetworkPolicy: an empty peer list admits nobody on that port. A rule
# without `from` would admit every peer.
policy() { helm template kbg "$CHART" --set networkPolicy.enabled=true "$@" | yq -o=json -I=0 'select(.kind == "NetworkPolicy") | .spec'; }
check "networkPolicy with empty peer lists admits nobody" \
	test "$(policy --set mode=webhook --set webhook.tls.secretName=s | yq -o=json -I=0 '[.ingress // [] | .[]]')" = '[]'
check "networkPolicy denies ingress in both modes" \
	test "$(policy --set mode=file | yq -o=json -I=0 '[.policyTypes, (.ingress // [])]')" = '[["Ingress"],[]]'
check "networkPolicy admits only the listed webhook peers" \
	test "$(policy --set mode=webhook --set webhook.tls.secretName=s --set 'networkPolicy.webhookFrom[0].ipBlock.cidr=10.0.0.0/24' |
		yq -o=json -I=0 '.ingress')" = '[{"ports":[{"port":"webhook"}],"from":[{"ipBlock":{"cidr":"10.0.0.0/24"}}]}]'
check "networkPolicy admits only the listed metrics peers" \
	test "$(policy --set mode=file --set 'networkPolicy.metricsFrom[0].podSelector.matchLabels.app=prom' |
		yq -o=json -I=0 '.ingress')" = '[{"ports":[{"port":"metrics"}],"from":[{"podSelector":{"matchLabels":{"app":"prom"}}}]}]'

# Values: a size with a unit is refused, not rendered as 0.
check "webhook.maxBodyBytes=16Mi is refused" \
	bash -c "! helm template kbg '$CHART' --set mode=webhook --set webhook.insecureHTTP=true --set webhook.maxBodyBytes=16Mi >/dev/null 2>&1"
check "webhook.maxConcurrentBatches=0 is refused" \
	bash -c "! helm template kbg '$CHART' --set mode=webhook --set webhook.insecureHTTP=true --set webhook.maxConcurrentBatches=0 >/dev/null 2>&1"
check "webhook.maxBodyBytes=16777216 renders" \
	test "$(helm template kbg "$CHART" --set mode=webhook --set webhook.insecureHTTP=true --set webhook.maxBodyBytes=16777216 |
		yq 'select(.kind == "Deployment") | .spec.template.spec.containers[0].args[] | select(. == "--max-body-bytes=*")')" = --max-body-bytes=16777216

# Args stay strings whatever the values contain.
args=$(helm template kbg "$CHART" --set mode=file --set 'cluster=eu: prod' --set 'extraArgs[0]=--note=a: b' |
	yq -o=json -I=0 'select(.kind == "DaemonSet") | .spec.template.spec.containers[0].args')
check "every arg renders as a string" test "$(yq -o=json -I=0 '[.[] | type] | unique' <<<"$args")" = '["!!str"]'
check "cluster and extraArgs keep ': '" test "$(yq -o=json -I=0 '[.[] | select(. == "--cluster=eu: prod" or . == "--note=a: b")]' <<<"$args")" = '["--cluster=eu: prod","--note=a: b"]'

# NOTES print the scheme the webhook serves.
notes() { KUBECONFIG=/dev/null helm install kbg "$CHART" --dry-run=client "$@" | sed -n '/^NOTES:/,$p'; }
http_notes=$(notes --set mode=webhook --set webhook.insecureHTTP=true)
check "NOTES for insecureHTTP say http:// and no CA" \
	bash -c 'grep -q "http://127.0.0.1:30443/" <<<"$1" && ! grep -qi "https://\|certificate" <<<"$1"' _ "$http_notes"
check "NOTES for TLS say https:// and the CA" \
	bash -c 'grep -q "https://127.0.0.1:30443/" <<<"$1" && grep -q "certificate-authority-data" <<<"$1"' _ \
	"$(notes --set mode=webhook --set webhook.tls.secretName=kbg-webhook-tls)"

if [[ $failures -ne 0 ]]; then
	echo "chart-check: $failures check(s) failed"
	exit 1
fi
echo "chart-check: PASS"
