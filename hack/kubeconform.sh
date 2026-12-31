#!/usr/bin/env bash
# Validates every chart rendering chart-check makes against the core
# Kubernetes schemas, strictly: unknown fields fail.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CHART=$ROOT/charts/kuberbacguard
KUBE_VERSION=${KUBE_VERSION:-1.37.0}
KUBECONFORM=${KUBECONFORM:-go run github.com/yannh/kubeconform/cmd/kubeconform@v0.8.0}

basic_ui=(--set ui.enabled=true --set ui.auth.mode=basic --set ui.auth.secretName=kbg-ui)
oidc_ui=(--set ui.enabled=true --set ui.auth.mode=oidc --set ui.auth.secretName=kbg-ui --set ui.externalURL=https://rbac.example.com
	--set ui.auth.oidc.issuerURL=https://dex.example.com --set ui.auth.oidc.clientID=kbg --set 'ui.auth.oidc.allowedGroups[0]=platform')
proxy_ui=(--set ui.enabled=true --set ui.auth.mode=proxy --set ui.service.targetPort=proxy
	--set 'ui.extraContainers[0].name=oauth2-proxy' --set 'ui.extraContainers[0].image=quay.io/oauth2-proxy/oauth2-proxy:v7.12.0')
pg=(--set database.url=postgres://krg@db.example.com:5432/krg --set database.passwordSecret.name=kbg-db --set database.caSecret.name=kbg-db-ca)
policy=(--set networkPolicy.enabled=true --set 'networkPolicy.metricsFrom[0].podSelector.matchLabels.app=prom'
	--set 'networkPolicy.uiFrom[0].podSelector.matchLabels.app=ingress')

modes=(
	"--set mode=file"
	"--set mode=webhook --set webhook.tls.secretName=kbg-webhook-tls"
	"--set mode=webhook --set webhook.insecureHTTP=true"
	"--set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2"
	"--set mode=webhook --set webhook.tls.secretName=kbg-webhook-tls --set webhook.replicas=2 ${pg[*]}"
	"--set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2 ${pg[*]}"
	"--set mode=webhook --set webhook.insecureHTTP=true --set publishSnapshot=true ${pg[*]}"
	"--set mode=file --set auditPolicy.configMap.name=audit-policy"
	"--set central.enabled=true ${pg[*]}"
)
uis=("" "${basic_ui[*]}" "${oidc_ui[*]}" "${proxy_ui[*]}" "--set ui.enabled=true")

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
n=0
for mode in "${modes[@]}"; do
	for ui in "${uis[@]}"; do
		n=$((n + 1))
		# shellcheck disable=SC2086 # mode and ui are lists of flags
		helm template kbg "$CHART" --namespace kuberbacguard $mode $ui "${policy[@]}" \
			--set 'serviceAccount.annotations.eks\.amazonaws\.com/role-arn=arn:aws:iam::111122223333:role/kbg' \
			>"$out/$n.yaml"
	done
done
# shellcheck disable=SC2086 # KUBECONFORM may be a command with arguments
$KUBECONFORM -strict -summary -kubernetes-version "$KUBE_VERSION" "$out"/*.yaml
