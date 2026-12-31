#!/usr/bin/env bash
# Lints and renders the chart in every mode and checks the rendered RBAC.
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

# yqs drops the blank lines yq leaves for a document's comments.
yqs() { yq -N "$@" | sed '/^$/d'; }

values() {
	case $1 in
	file) echo "--set mode=file" ;;
	webhook-tls) echo "--set mode=webhook --set webhook.tls.secretName=kbg-webhook-tls" ;;
	webhook-http) echo "--set mode=webhook --set webhook.insecureHTTP=true" ;;
	eks) echo "--set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2" ;;
	esac
}
for name in file webhook-tls webhook-http eks; do
	# shellcheck disable=SC2046
	check "helm lint $name" helm lint --quiet "$CHART" $(values "$name")
	# shellcheck disable=SC2046
	out=$(helm template kbg "$CHART" --namespace kuberbacguard $(values "$name"))
	rules=$(yq -o=json -I=0 'select(.kind == "ClusterRole") | .rules' <<<"$out")
	check "$name ClusterRole lists the RBAC and what runs as each account, without pods" \
		test "$rules" = '[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles","clusterroles","rolebindings","clusterrolebindings"],"verbs":["list"]},{"apiGroups":["apps"],"resources":["deployments","statefulsets","daemonsets"],"verbs":["list"]},{"apiGroups":["batch"],"resources":["cronjobs"],"verbs":["list"]}]'
	kinds=$(yq -N '.kind' <<<"$out" | sort | tr '\n' ' ')
	case $name in
	file) want="ClusterRole ClusterRoleBinding DaemonSet PersistentVolumeClaim Service ServiceAccount " ;;
	eks) want="ClusterRole ClusterRoleBinding Deployment PersistentVolumeClaim Service ServiceAccount " ;;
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
check "webhook asks for no client certificate by default" bash -c "! grep -q client-ca <<<\"\$1\"" _ "$hook"
check "webhook.tls.clientCASecret is mounted and passed" \
	test "$(helm template kbg "$CHART" --set mode=webhook --set webhook.tls.secretName=s --set webhook.tls.clientCASecret.name=c --set webhook.tls.clientCASecret.key=k |
		yq -N -o=json -I=0 '.spec.template.spec | [.volumes[] | select(.name == "client-ca") | .secret, .containers[0].args[] | select(test("client-ca")),
			(.containers[0].volumeMounts[] | select(.name == "client-ca") | .mountPath)] | select(length > 0)')" = \
	'[{"secretName":"c","items":[{"key":"k","path":"ca.crt"}]},"--tls-client-ca-file=/etc/kuberbacguard/client-ca/ca.crt","/etc/kuberbacguard/client-ca"]'
check "webhook.tls.clientCASecret without TLS is refused" \
	bash -c "helm template kbg '$CHART' --set mode=webhook --set webhook.insecureHTTP=true --set webhook.tls.clientCASecret.name=c 2>&1 | grep -q 'needs webhook.tls.secretName'"
check "an unknown mode is refused" bash -c "! helm template kbg '$CHART' --set mode=both >/dev/null 2>&1"

# eks: one non-root replica reading CloudWatch Logs; no host path, webhook
# port, webhook Service or TLS; the IRSA role arrives as a ServiceAccount
# annotation.
eks=$(helm template kbg "$CHART" --set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2 \
	--set 'serviceAccount.annotations.eks\.amazonaws\.com/role-arn=arn:aws:iam::111122223333:role/kbg')
eks_deploy=$(yq 'select(.kind == "Deployment")' <<<"$eks")
eksc() { yq -o=json -I=0 ".spec.template.spec | $1" <<<"$eks_deploy"; }
check "eks mode is one non-root replica" \
	test "$(yq '[.spec.replicas, .spec.template.spec.securityContext.runAsNonRoot] | join(",")' <<<"$eks_deploy")" = 1,true
check "eks mode mounts only the database and /tmp" \
	test "$(eksc '[.volumes[] | keys | .[] | select(. != "name")]')/$(eksc '[.containers[0].volumeMounts[].name]')" = '["persistentVolumeClaim","emptyDir"]/["data","tmp"]'
check "eks mode serves only metrics" test "$(eksc '[.containers[0].ports[].name]')" = '["metrics"]'
check "eks mode has no webhook Service" \
	test "$(yq 'select(.kind == "Service") | .metadata.name' <<<"$eks" | tr '\n' ,)" = kbg-kuberbacguard-metrics,
check "eks mode passes the cluster, region and lateness" \
	test "$(eksc '[.containers[0].args[] | select(test("^--(mode|eks-cluster|region|since|settle|late|margin)="))]')" = \
	'["--mode=eks","--eks-cluster=demo","--region=us-west-2","--since=168h","--settle=5m","--late=1h","--margin=2m"]'
check "eks mode passes a custom log group" \
	test "$(helm template kbg "$CHART" --set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2 --set eks.logGroup=/custom/audit |
		yq 'select(.kind == "Deployment") | .spec.template.spec.containers[0].args[] | select(. == "--log-group=*")')" = --log-group=/custom/audit
check "the ServiceAccount carries the IRSA role annotation" \
	test "$(yq 'select(.kind == "ServiceAccount") | .metadata.annotations["eks.amazonaws.com/role-arn"]' <<<"$eks")" = arn:aws:iam::111122223333:role/kbg
check "no ServiceAccount annotations by default" \
	test "$(helm template kbg "$CHART" | yqs 'select(.kind == "ServiceAccount") | .metadata | has("annotations")')" = false
check "eks without a cluster name or region is refused" bash -c "! helm template kbg '$CHART' --set mode=eks --set eks.region=us-west-2 >/dev/null 2>&1 &&
	! helm template kbg '$CHART' --set mode=eks --set eks.clusterName=demo >/dev/null 2>&1"
check "eks lateness that is not a duration is refused, 0 turns a quiet gap off" bash -c "! helm template kbg '$CHART' --set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2 --set eks.late=1 >/dev/null 2>&1 &&
	helm template kbg '$CHART' --set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2 --set-string eks.classQuietGap=0 | grep -q -- '--class-quiet-gap=0'"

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

# UI: off by default. With it the ClusterRole adds only reads of pods,
# ReplicaSets and Jobs, and no rendering grants a verb beyond list.
check "the UI is off by default" \
	test "$(helm template kbg "$CHART" | yqs 'select(.kind == "DaemonSet") | [.spec.template.spec.containers[].name] | join(",")')" = collect
basic_ui=(--set ui.enabled=true --set ui.auth.mode=basic --set ui.auth.secretName=kbg-ui)
oidc_ui=(--set ui.enabled=true --set ui.auth.mode=oidc --set ui.auth.secretName=kbg-ui --set ui.externalURL=https://rbac.example.com
	--set ui.auth.oidc.issuerURL=https://dex.example.com --set ui.auth.oidc.clientID=kbg --set 'ui.auth.oidc.allowedGroups[0]=platform')
ui_none=$(helm template kbg "$CHART" --set mode=file --set ui.enabled=true)
ui_basic=$(helm template kbg "$CHART" --set mode=webhook --set webhook.tls.secretName=s "${basic_ui[@]}")
ui_oidc=$(helm template kbg "$CHART" --set mode=file "${oidc_ui[@]}")
check "helm lint with the UI in each auth mode" bash -c "helm lint --quiet '$CHART' --set ui.enabled=true >/dev/null &&
	helm lint --quiet '$CHART' ${basic_ui[*]} >/dev/null && helm lint --quiet '$CHART' ${oidc_ui[*]} >/dev/null &&
	helm lint --quiet '$CHART' --set ui.enabled=true --set ui.auth.mode=proxy --set ui.service.targetPort=proxy \
		--set 'ui.extraContainers[0].name=oauth2-proxy' --set 'ui.extraContainers[0].image=quay.io/oauth2-proxy/oauth2-proxy:v7.12.0' >/dev/null"
check "proxy mode refuses a setup no proxy can reach, allows an outside proxy" bash -c "! helm template kbg '$CHART' --set ui.enabled=true --set ui.auth.mode=proxy >/dev/null 2>&1 &&
	helm template kbg '$CHART' --set ui.enabled=true --set ui.auth.mode=proxy --set 'ui.auth.proxy.trustedCIDRs[0]=10.0.5.7/32' --set networkPolicy.enabled=true | grep -q -- '--listen=:8080'"
# Any pod could set the user header if every address were trusted, or if no
# NetworkPolicy kept other pods off the UI port.
proxy_out=(--set ui.enabled=true --set ui.auth.mode=proxy --set networkPolicy.enabled=true)
check "proxy mode refuses a /0 trusted CIDR" bash -c "for cidr in 0.0.0.0/0 ::/0 10.0.0.0/0; do
	helm template kbg '$CHART' ${proxy_out[*]} --set 'ui.auth.proxy.trustedCIDRs[0]=127.0.0.0/8' --set \"ui.auth.proxy.trustedCIDRs[1]=\$cidr\" 2>&1 |
		grep -q 'trusts every address' || exit 1
done"
check "proxy mode trusting addresses beyond loopback needs networkPolicy" \
	bash -c "helm template kbg '$CHART' --set ui.enabled=true --set ui.auth.mode=proxy --set 'ui.auth.proxy.trustedCIDRs[0]=10.0.5.7/32' 2>&1 |
		grep -q 'needs networkPolicy.enabled'"
check "a refresh that is not a duration is refused" bash -c "! helm template kbg '$CHART' --set ui.enabled=true --set ui.refresh=often >/dev/null 2>&1"
check "ui.maxRBACAge is passed when set, for a refresh above 15m" bash -c "! grep -q -- --max-rbac-age <<<\"\$1\" &&
	helm template kbg '$CHART' --set ui.enabled=true --set ui.refresh=30m --set ui.maxRBACAge=1h | grep -q -- '\"--max-rbac-age=1h\"' &&
	! helm template kbg '$CHART' --set ui.enabled=true --set ui.maxRBACAge=long >/dev/null 2>&1" _ "$ui_none"
check "UI ClusterRole adds reads of pods, replicasets and jobs only" \
	test "$(yq -o=json -I=0 'select(.kind == "ClusterRole") | .rules' <<<"$ui_none")" = '[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles","clusterroles","rolebindings","clusterrolebindings"],"verbs":["list"]},{"apiGroups":[""],"resources":["pods"],"verbs":["list"]},{"apiGroups":["apps"],"resources":["replicasets","deployments","statefulsets","daemonsets"],"verbs":["list"]},{"apiGroups":["batch"],"resources":["jobs","cronjobs"],"verbs":["list"]}]'
others=$(for out in "$file" "$hook" "$eks" "$ui_none" "$ui_basic" "$ui_oidc"; do
	yq -N 'select(.kind == "ClusterRole" or .kind == "Role") | .rules[].verbs[]' <<<"$out"
done | { grep -vx list || true; } | sort -u | tr '\n' ' ')
check "no rendering grants a verb other than list" test -z "$others"
uic() { yqs "select(.kind == \"$1\") | .spec.template.spec.containers[] | select(.name == \"ui\") | $2" <<<"$3"; }
check "UI with auth none listens on loopback, no ui Service" \
	test "$(uic DaemonSet '.args[] | select(. == "--listen=*")' "$ui_none")/$(yq 'select(.kind == "Service") | .metadata.name' <<<"$ui_none" | tr '\n' ,)" = \
	"--listen=127.0.0.1:8080/kbg-kuberbacguard-metrics,"
check "UI with basic listens on all addresses behind a ui Service" \
	test "$(uic Deployment '.args[] | select(. == "--listen=*")' "$ui_basic")/$(yq 'select(.kind == "Service" and .metadata.name == "kbg-kuberbacguard-ui") | .spec.ports[0].targetPort' <<<"$ui_basic")" = "--listen=:8080/ui"
check "UI reads its secret files read-only" \
	test "$(uic Deployment '.volumeMounts[] | select(.name == "ui-auth") | .readOnly' "$ui_basic")/$(yq 'select(.kind == "Deployment") | .spec.template.spec.volumes[] | select(.name == "ui-auth") | .secret.secretName' <<<"$ui_basic")" = true/kbg-ui
check "UI writes exceptions by default, through a writable data mount" \
	test "$(uic DaemonSet '.args[] | select(. == "--read-only")' "$ui_none")/$(uic DaemonSet '.volumeMounts[] | select(.name == "data") | .readOnly // false' "$ui_none")" = /false
check "ui.readOnly refuses exception writes" \
	test "$(uic DaemonSet '.args[] | select(. == "--read-only")' "$(helm template kbg "$CHART" --set mode=file --set ui.enabled=true --set ui.readOnly=true)")" = --read-only
check "UI has a liveness probe and no readiness probe" \
	test "$(uic DaemonSet '[has("livenessProbe"), has("readinessProbe")] | join(",")' "$ui_none")" = true,false
check "UI runs as 65532, non-root, in both modes" \
	test "$(uic DaemonSet '.securityContext | [.runAsUser, .runAsGroup, .runAsNonRoot] | join(",")' "$ui_none")/$(uic Deployment '.securityContext | [.runAsUser, .runAsGroup, .runAsNonRoot] | join(",")' "$ui_basic")" = 65532,65532,true/65532,65532,true
check "file mode pod shares group 65532 with the UI" \
	test "$(yqs 'select(.kind == "DaemonSet") | .spec.template.spec.securityContext | [.runAsUser, .runAsGroup, .fsGroup] | join(",")' <<<"$ui_none")" = 0,65532,65532
check "UI oidc passes the external URL and allow list" \
	test "$(uic DaemonSet '[.args[] | select(. == "--external-url=*" or . == "--oidc-allowed-groups=*")] | join(" ")' "$ui_oidc")" = "--external-url=https://rbac.example.com --oidc-allowed-groups=platform"
check "UI basic without a secret is refused" bash -c "! helm template kbg '$CHART' --set ui.enabled=true --set ui.auth.mode=basic >/dev/null 2>&1"
check "UI oidc without an external URL is refused" \
	bash -c "! helm template kbg '$CHART' ${oidc_ui[*]} --set ui.externalURL= >/dev/null 2>&1"
check "UI oidc without an allow list is refused" \
	bash -c "! helm template kbg '$CHART' ${oidc_ui[*]} --set 'ui.auth.oidc.allowedGroups=null' >/dev/null 2>&1"
check "an unknown UI auth mode is refused" bash -c "! helm template kbg '$CHART' --set ui.enabled=true --set ui.auth.mode=ldap >/dev/null 2>&1"
check "networkPolicy admits only the listed UI peers" \
	test "$(policy --set mode=webhook --set webhook.tls.secretName=s "${basic_ui[@]}" --set 'networkPolicy.uiFrom[0].podSelector.matchLabels.app=ingress' |
		yq -o=json -I=0 '.ingress')" = '[{"ports":[{"port":"ui"}],"from":[{"podSelector":{"matchLabels":{"app":"ingress"}}}]}]'
check "networkPolicy has no UI rule with auth none" \
	test "$(policy --set mode=file --set ui.enabled=true --set 'networkPolicy.uiFrom[0].podSelector.matchLabels.app=ingress' | yq -o=json -I=0 '.ingress')" = '[]'
sidecar=$(helm template kbg "$CHART" --set ui.enabled=true --set ui.auth.mode=proxy --set ui.service.targetPort=proxy \
	--set 'ui.extraContainers[0].name=oauth2-proxy' --set 'ui.extraContainers[0].image=quay.io/oauth2-proxy/oauth2-proxy:v7.12.0')
check "UI extraContainers join the pod and the Service can target them" \
	test "$(yqs 'select(.kind == "DaemonSet") | [.spec.template.spec.containers[].name] | join(",")' <<<"$sidecar")/$(yq 'select(.kind == "Service" and .metadata.name == "kbg-kuberbacguard-ui") | .spec.ports[0].targetPort' <<<"$sidecar")" = collect,ui,oauth2-proxy/proxy

# Postgres: no PVC, the password only as a mounted Secret, file mode refused.
# Webhook replicas above 1 need it, and roll with a PodDisruptionBudget and a
# spread over nodes. The UI runs as its own Deployment.
pg=(--set database.url=postgres://krg@db.example.com:5432/krg --set database.passwordSecret.name=kbg-db --set database.caSecret.name=kbg-db-ca)
ha=(--set mode=webhook --set webhook.tls.secretName=s --set webhook.replicas=2 "${pg[@]}")
check "helm lint with Postgres in webhook HA and eks" bash -c "helm lint --quiet '$CHART' ${ha[*]} ${basic_ui[*]} >/dev/null &&
	helm lint --quiet '$CHART' --set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2 ${pg[*]} >/dev/null"
pg_ha=$(helm template kbg "$CHART" "${ha[@]}" "${basic_ui[@]}")
pg_eks=$(helm template kbg "$CHART" --set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2 --set webhook.replicas=3 "${pg[@]}" --set ui.enabled=true)
pg_one=$(helm template kbg "$CHART" --set mode=webhook --set webhook.insecureHTTP=true "${pg[@]}")
check "a URL renders no PVC" test "$(for out in "$pg_ha" "$pg_eks" "$pg_one"; do yq -N '.kind' <<<"$out"; done | grep -c PersistentVolumeClaim)" = 0
check "webhook HA renders two Deployments, a PDB and the three Services" \
	test "$(yq -N '.kind' <<<"$pg_ha" | sort | tr '\n' ' ')" = "ClusterRole ClusterRoleBinding Deployment Deployment PodDisruptionBudget Service Service Service ServiceAccount "
deploy() { yq "select(.kind == \"Deployment\" and .metadata.name == \"$1\")" <<<"$2"; }
collector_ha=$(deploy kbg-kuberbacguard "$pg_ha")
check "webhook HA runs two collectors, rolling one pod at a time" \
	test "$(yq -o=json -I=0 '[.spec.replicas, .spec.strategy]' <<<"$collector_ha")" = '[2,{"type":"RollingUpdate","rollingUpdate":{"maxSurge":1,"maxUnavailable":0}}]'
check "webhook HA spreads the collectors over nodes" \
	test "$(yq -o=json -I=0 '.spec.template.spec.topologySpreadConstraints' <<<"$collector_ha")" = \
	'[{"maxSkew":1,"topologyKey":"kubernetes.io/hostname","whenUnsatisfiable":"ScheduleAnyway","labelSelector":{"matchLabels":{"app.kubernetes.io/name":"kuberbacguard","app.kubernetes.io/instance":"kbg"}}}]'
check "the PodDisruptionBudget lets one collector go at a time" \
	test "$(yq -o=json -I=0 'select(.kind == "PodDisruptionBudget") | .spec' <<<"$pg_ha")" = \
	'{"maxUnavailable":1,"selector":{"matchLabels":{"app.kubernetes.io/name":"kuberbacguard","app.kubernetes.io/instance":"kbg"}}}'
check "one webhook collector on Postgres rolls, with no PDB or spread" \
	test "$(deploy kbg-kuberbacguard "$pg_one" | yq -o=json -I=0 '[.spec.replicas, .spec.strategy.type, (.spec.template.spec | has("topologySpreadConstraints"))]')/$(yq -N '.kind' <<<"$pg_one" | grep -c PodDisruptionBudget)" = '[1,"RollingUpdate",false]/0'
collector_sleep() { deploy kbg-kuberbacguard "$1" | yq -o=json -I=0 '.spec.template.spec.containers[] | select(.name == "collect") | .lifecycle.preStop.sleep'; }
check "webhook collectors on Postgres serve 5s after deletion, eks's does not" \
	test "$(collector_sleep "$pg_ha")/$(collector_sleep "$pg_one")/$(collector_sleep "$pg_eks")" = '{"seconds":5}/{"seconds":5}/null'
check "eks with a URL stays one replica with Recreate" \
	test "$(deploy kbg-kuberbacguard "$pg_eks" | yq -o=json -I=0 '[.spec.replicas, .spec.strategy.type]')/$(yq -N '.kind' <<<"$pg_eks" | grep -c PodDisruptionBudget)" = '[1,"Recreate"]/0'
check "webhook.replicas above 1 without a URL is refused" \
	bash -c "helm template kbg '$CHART' --set mode=webhook --set webhook.insecureHTTP=true --set webhook.replicas=2 2>&1 | grep -q 'needs database.url'"
check "mode=file with a URL is refused, naming webhook mode" \
	bash -c "helm template kbg '$CHART' --set mode=file --set database.url=postgres://krg@db/krg 2>&1 | grep -q 'Collect into Postgres with mode=webhook'"
check "a URL that is not postgres:// is refused" \
	bash -c "helm template kbg '$CHART' --set mode=webhook --set webhook.insecureHTTP=true --set database.url=/data/kbg.db 2>&1 | grep -q 'must be a postgres:// URL'"
check "a URL with a password is refused" bash -c "for url in postgres://krg:hunter2@db/krg postgresql://krg:@db/krg \
	'postgres://krg@db/krg?password=hunter2' 'postgres://krg@db/krg?sslmode=verify-full&sslpassword=x'; do
	helm template kbg '$CHART' --set mode=webhook --set webhook.insecureHTTP=true --set-string \"database.url=\$url\" 2>&1 | grep -q 'holds a password' || exit 1
done"
# Every container of every Deployment, the collector's and the UI's. yq
# prints "" or [] for each other document.
containers() { yq -o=json -I=0 "select(.kind == \"Deployment\") | .spec.template.spec.containers[] | $1" <<<"$2" | grep -vx '""\|\[\]'; }
check "the password reaches the pods only as a mounted Secret" \
	test "$(containers '[.name, ([.env[].name] | join(",")), has("envFrom"),
		(.args[] | select(test("^--db"))), (.volumeMounts[] | select(.name == "db-password") | .mountPath + " " + (.readOnly | tostring))] | join(" ")' "$pg_ha" |
		tr '\n' '|')/$(yq -N '.kind' <<<"$pg_ha" | grep -c '^Secret$')/$(yq -o=json -I=0 'select(.kind == "Deployment") | .spec.template.spec.volumes[] | select(.name == "db-password") | .secret' <<<"$pg_ha" | sort -u)" = \
	'"collect GOMEMLIMIT,PGSSLROOTCERT false --db=postgres://krg@db.example.com:5432/krg --db-password-file=/etc/kuberbacguard/db/password /etc/kuberbacguard/db true"|"ui GOMEMLIMIT,PGSSLROOTCERT false --db=postgres://krg@db.example.com:5432/krg --db-password-file=/etc/kuberbacguard/db/password /etc/kuberbacguard/db true"|/0/{"secretName":"kbg-db","defaultMode":288,"items":[{"key":"password","path":"password"}]}'
check "the CA Secret is mounted and named by PGSSLROOTCERT" \
	test "$(containers '[(.env[] | select(.name == "PGSSLROOTCERT") | .value), (.volumeMounts[] | select(.name == "db-ca") | .mountPath)] | join(" ")' "$pg_ha" | sort -u)/$(yq -o=json -I=0 'select(.kind == "Deployment") | .spec.template.spec.volumes[] | select(.name == "db-ca") | .secret' <<<"$pg_ha" | sort -u)" = \
	'"/etc/kuberbacguard/db-ca/ca.crt /etc/kuberbacguard/db-ca"/{"secretName":"kbg-db-ca","items":[{"key":"ca.crt","path":"ca.crt"}]}'
check "without the Secrets nothing is mounted for the database" \
	test "$(containers '[([.env[].name] | join(",")), (.args[] | select(test("^--db"))), ([.volumeMounts[].name] | join(","))]' \
		"$(helm template kbg "$CHART" --set mode=webhook --set webhook.insecureHTTP=true --set database.url=postgres://krg@db/krg)")" = '["GOMEMLIMIT","--db=postgres://krg@db/krg","tmp"]'
check "with a URL the UI is its own one-replica Deployment" \
	test "$(yq -o=json -I=0 '[.spec.template.spec.containers[].name]' <<<"$collector_ha")/$(deploy kbg-kuberbacguard-ui "$pg_ha" |
		yq -o=json -I=0 '[.spec.replicas, [.spec.template.spec.containers[].name], [.spec.template.spec.volumes[].name], .spec.selector.matchLabels]')" = \
	'["collect"]/[1,["ui"],["db-password","db-ca","tmp","ui-auth"],{"app.kubernetes.io/name":"kuberbacguard-ui","app.kubernetes.io/instance":"kbg"}]'
check "the webhook and metrics Services reach only collectors, the UI Service only the UI" \
	test "$(yq -o=json -I=0 'select(.kind == "Service") | .metadata.name + " " + .spec.selector["app.kubernetes.io/name"]' <<<"$pg_ha" | tr '\n' ,)" = \
	'"kbg-kuberbacguard-metrics kuberbacguard","kbg-kuberbacguard-webhook kuberbacguard","kbg-kuberbacguard-ui kuberbacguard-ui",'
check "with a URL the collectors still list ClusterRoles, which hold the cluster's identity" \
	test "$(yq -o=json -I=0 'select(.kind == "ClusterRole") | .rules[0]' <<<"$pg_ha")" = '{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles","clusterroles","rolebindings","clusterrolebindings"],"verbs":["list"]}'
check "with a URL the NetworkPolicy covers the collectors and the UI pod" \
	test "$(helm template kbg "$CHART" "${ha[@]}" "${basic_ui[@]}" --set networkPolicy.enabled=true | yq -o=json -I=0 'select(.kind == "NetworkPolicy") | .spec.podSelector')" = \
	'{"matchLabels":{"app.kubernetes.io/instance":"kbg"},"matchExpressions":[{"key":"app.kubernetes.io/name","operator":"In","values":["kuberbacguard","kuberbacguard-ui"]}]}'
check "no Postgres rendering grants a verb other than list" test -z "$(for out in "$pg_ha" "$pg_eks" "$pg_one"; do
	yq -N 'select(.kind == "ClusterRole" or .kind == "Role") | .rules[].verbs[]' <<<"$out"
done | { grep -vx list || true; })"
check "with a URL the UI's ports may repeat the collector's" bash -c "helm template kbg '$CHART' ${ha[*]} --set ui.enabled=true --set ui.port=9090 >/dev/null"

# publishSnapshot: the collector stores its RBAC and workloads, so it lists the
# pods and workloads the UI lists, and nothing more.
check "publishSnapshot is off by default" \
	test "$(for out in "$file" "$hook" "$eks" "$ui_none" "$pg_ha" "$pg_eks"; do grep -c -- --publish-snapshot <<<"$out"; done | sort -u)" = 0
publish_ok() { # helm args...; the collector alone publishes, with the UI's ClusterRole
	local out
	out=$(helm template kbg "$CHART" --set publishSnapshot=true "$@") || return 1
	[[ $(yq -o=json -I=0 'select(.kind == "ClusterRole") | .rules' <<<"$out") == "$(yq -o=json -I=0 'select(.kind == "ClusterRole") | .rules' <<<"$ui_none")" ]] &&
		[[ $(yq -N 'select(.kind == "Deployment" or .kind == "DaemonSet") | .spec.template.spec.containers[] | select(.args[] == "--publish-snapshot") | .name' <<<"$out") == collect ]]
}
check "publishSnapshot adds list on pods, replicasets and jobs and no other verb: file" publish_ok --set mode=file
check "publishSnapshot adds the same in webhook HA on Postgres" publish_ok "${ha[@]}"
check "publishSnapshot adds the same in eks on Postgres" publish_ok --set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2 "${pg[@]}"
check "publishSnapshot with the UI adds nothing twice" publish_ok "${ha[@]}" --set ui.enabled=true
check "publishSnapshot that is not a boolean is refused" \
	bash -c "! helm template kbg '$CHART' --set-string publishSnapshot=true >/dev/null 2>&1"

# auditPolicy.configMap: the collector alone reads the policy, in every mode, and
# stores it for the UI.
check "auditPolicy is off by default" \
	test "$(for out in "$file" "$hook" "$eks" "$ui_none" "$pg_ha" "$pg_eks"; do grep -c -- audit-policy <<<"$out"; done | sort -u)" = 0
policy_ok() { # helm args...
	[[ $(helm template kbg "$CHART" --set auditPolicy.configMap.name=p --set auditPolicy.configMap.key=k --set ui.enabled=true "$@" |
		yq -N -o=json -I=0 'select(.kind == "Deployment" or .kind == "DaemonSet") | .spec.template.spec | [.volumes[] | select(.name == "audit-policy") | .configMap,
			(.containers[] | [.name, (.args[] | select(test("audit-policy"))), (.volumeMounts[] | select(.name == "audit-policy") | .mountPath + " " + (.readOnly | tostring))] | select(length > 1))] | select(length > 0)') == \
	'[{"name":"p","items":[{"key":"k","path":"policy.yaml"}]},["collect","--audit-policy-file=/etc/kuberbacguard/audit-policy/policy.yaml","/etc/kuberbacguard/audit-policy true"]]' ]]
}
check "auditPolicy.configMap reaches the collector alone: file" policy_ok --set mode=file
check "auditPolicy.configMap reaches the collector alone: webhook" policy_ok --set mode=webhook --set webhook.insecureHTTP=true
check "auditPolicy.configMap reaches the collector alone: webhook HA on Postgres" policy_ok "${ha[@]}"
check "auditPolicy.configMap reaches the collector alone: eks" policy_ok --set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2
check "an unknown key under auditPolicy is refused" \
	bash -c "! helm template kbg '$CHART' --set auditPolicy.name=p >/dev/null 2>&1"

# central.enabled: only the UI, its Service and its NetworkPolicy. It serves
# every cluster from the database and holds no login to the cluster it is in.
central=(--set central.enabled=true "${pg[@]}")
central_none=$(helm template central "$CHART" "${central[@]}")
central_basic=$(helm template central "$CHART" "${central[@]}" "${basic_ui[@]}" --set networkPolicy.enabled=true \
	--set 'networkPolicy.uiFrom[0].podSelector.matchLabels.app=ingress' --set 'networkPolicy.metricsFrom[0].podSelector.matchLabels.app=prom')
check "helm lint the central page with auth none and basic" bash -c "helm lint --quiet '$CHART' ${central[*]} >/dev/null &&
	helm lint --quiet '$CHART' ${central[*]} ${basic_ui[*]} >/dev/null"
check "the central page renders a Deployment alone, with sign-in and a policy also those" \
	test "$(yq -N '.kind' <<<"$central_none" | sort | tr '\n' ' ')/$(yq -N '.kind' <<<"$central_basic" | sort | tr '\n' ' ')" = "Deployment /Deployment NetworkPolicy Service "
check "the central pod runs the UI alone, for every cluster" \
	test "$(yq -o=json -I=0 'select(.kind == "Deployment") | [.metadata.name, .spec.replicas, [.spec.template.spec.containers[].name], [.spec.template.spec.containers[0].args[] | select(test("^(serve|--all-clusters|--db=.*|--cluster.*)$"))]]' <<<"$central_none")" = \
	'["central-kuberbacguard-ui",1,["ui"],["serve","--all-clusters","--db=postgres://krg@db.example.com:5432/krg"]]'
check "the central pod mounts no ServiceAccount token" \
	test "$(yq -o=json -I=0 'select(.kind == "Deployment") | .spec.template.spec | [.automountServiceAccountToken, has("serviceAccountName"), [.volumes[].name]]' <<<"$central_none")" = '[false,false,["db-password","db-ca","tmp"]]'
check "the central pod runs as a ServiceAccount named in values, still with no token" \
	test "$(helm template central "$CHART" "${central[@]}" --set serviceAccount.name=viewer | yq -o=json -I=0 'select(.kind == "Deployment") | .spec.template.spec | [.serviceAccountName, .automountServiceAccountToken]')" = '["viewer",false]'
check "a one-cluster UI keeps its token and serves its cluster" \
	test "$(deploy kbg-kuberbacguard-ui "$pg_ha" | yq -o=json -I=0 '[(.spec.template.spec | has("automountServiceAccountToken")), .spec.template.spec.serviceAccountName, [.spec.template.spec.containers[0].args[] | select(test("cluster"))]]')" = '[false,"kbg-kuberbacguard",["--cluster=default"]]'
check "the central Service and NetworkPolicy reach only its UI port" \
	test "$(yq 'select(.kind == "Service") | .spec.selector["app.kubernetes.io/name"] + " " + .spec.ports[0].targetPort' <<<"$central_basic")/$(yq 'select(.kind == "NetworkPolicy") | .spec' <<<"$central_basic" | yq -o=json -I=0 '.ingress')" = \
	'kuberbacguard-ui ui/[{"ports":[{"port":"ui"}],"from":[{"podSelector":{"matchLabels":{"app":"ingress"}}}]}]'
check "the central page checks sign-in values without ui.enabled" \
	bash -c "helm template central '$CHART' ${central[*]} --set ui.auth.mode=basic 2>&1 | grep -q 'needs ui.auth.secretName'"
check "the central page without a URL is refused" \
	bash -c "helm template central '$CHART' --set central.enabled=true 2>&1 | grep -q 'central.enabled needs database.url'"
# On a collector's release, central.enabled would delete the collector.
check "the central page is refused on a collector's release" bash -c "for set in mode=webhook,webhook.insecureHTTP=true \
	mode=eks,eks.clusterName=demo,eks.region=us-west-2 cluster=prod publishSnapshot=true; do
	helm template central '$CHART' ${central[*]} --set \"\$set\" 2>&1 | grep -q 'install the central page as a release of its own' || exit 1
done"
check "auditPolicy on the central page is refused" \
	bash -c "helm template central '$CHART' ${central[*]} --set auditPolicy.configMap.name=p 2>&1 | grep -q \"set auditPolicy.configMap.name on each cluster's own release\""

# NOTES print the scheme the webhook serves. The inner bash expands $1.
notes() { KUBECONFIG=/dev/null helm install kbg "$CHART" --dry-run=client "$@" | sed -n '/^NOTES:/,$p'; }
http_notes=$(notes --set mode=webhook --set webhook.insecureHTTP=true)
# shellcheck disable=SC2016
check "NOTES for insecureHTTP say http:// and no CA" \
	bash -c 'grep -q "http://127.0.0.1:30443/" <<<"$1" && ! grep -qi "https://\|certificate" <<<"$1"' _ "$http_notes"
# shellcheck disable=SC2016
check "NOTES for TLS say https:// and the CA" \
	bash -c 'grep -q "https://127.0.0.1:30443/" <<<"$1" && grep -q "certificate-authority-data" <<<"$1"' _ \
	"$(notes --set mode=webhook --set webhook.tls.secretName=kbg-webhook-tls)"
# shellcheck disable=SC2016
check "NOTES for eks name the log group and the IAM action" \
	bash -c 'grep -q "log group /aws/eks/demo/cluster in us-west-2" <<<"$1" && grep -q "logs:FilterLogEvents" <<<"$1"' _ \
	"$(notes --set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2)"

# shellcheck disable=SC2016
check "NOTES with a URL report from a collector with the URL and password file" \
	bash -c 'grep -q "app.kubernetes.io/name=kuberbacguard,app.kubernetes.io/instance=kbg" <<<"$1" &&
		grep -q -- "--db '"'"'postgres://krg@db.example.com:5432/krg'"'"' --db-password-file /etc/kuberbacguard/db/password" <<<"$1" &&
		grep -q "port-forward deployment/kbg-kuberbacguard-ui" <<<"$1"' _ \
	"$(notes "${ha[@]}" --set ui.enabled=true)"
# A collector's login that does not own the tables may not read exceptions, so
# report needs another login, whose password no mounted Secret holds.
# shellcheck disable=SC2016
check "NOTES with a URL also report as krg_report, its password on stdin" \
	bash -c 'grep -q "exec -i" <<<"$1" && grep -q -- "--db '"'"'postgres://krg_report@db.example.com:5432/krg'"'"' --db-password-file /dev/stdin" <<<"$1"' _ \
	"$(notes "${ha[@]}")"

# shellcheck disable=SC2016
check "NOTES for the central page name publishSnapshot and no collector" \
	bash -c 'grep -q "publishSnapshot=true" <<<"$1" && grep -q "port-forward deployment/kbg-kuberbacguard-ui" <<<"$1" && ! grep -q "is collecting" <<<"$1"' _ \
	"$(notes "${central[@]}")"

# An upgrade on Postgres names the grants the new table needs, for every login.
# Only `helm template` renders an upgrade with no cluster, and it leaves NOTES
# out, so a copy of the chart renders them as a manifest.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$CHART" "$work/chart"
{
	printf '{{- define "notes" }}'
	cat "$CHART/templates/NOTES.txt"
	printf '{{- end }}'
} >"$work/chart/templates/_notes.tpl"
printf 'notes: {{ include "notes" . | toJson }}\n' >"$work/chart/templates/notes.yaml"
notes_of() { helm template kbg "$work/chart" -s templates/notes.yaml "$@" | yq '.notes'; }
names_grants() { # release, its flags...
	local release=$1
	shift
	# shellcheck disable=SC2016
	check "NOTES of an upgrade name the grants on the new tables, those of an install do not ($release)" \
		bash -c 'grep -q "GRANT SELECT, INSERT, UPDATE ON history, births TO krg_collector;" <<<"$1" && grep -q "GRANT SELECT ON history, births TO krg_report, krg_ui;" <<<"$1" &&
			grep -q "publishSnapshot=true\|is collecting" <<<"$2" && ! grep -q "history\|births" <<<"$2"' _ \
		"$(notes_of --is-upgrade "$@")" "$(notes_of "$@")"
}
names_grants ha "${ha[@]}"
names_grants central "${central[@]}"
# shellcheck disable=SC2016
check "NOTES of an upgrade on SQLite name no grant" \
	bash -c 'grep -q "is collecting" <<<"$1" && ! grep -q GRANT <<<"$1"' _ "$(notes_of --is-upgrade --set mode=file)"

# The webhook address in NOTES follows the Service: a NodePort on loopback
# only when there is one to name.
# shellcheck disable=SC2016
check "NOTES for a ClusterIP webhook name no NodePort" \
	bash -c '! grep -q "127.0.0.1" <<<"$1" && grep -q "kubectl -n default get service kbg-kuberbacguard-webhook" <<<"$1"' _ \
	"$(notes --set mode=webhook --set webhook.tls.secretName=s --set webhook.service.type=ClusterIP)"
# shellcheck disable=SC2016
check "NOTES for a NodePort Kubernetes assigns tell how to find it" \
	bash -c '! grep -q "127.0.0.1:/" <<<"$1" && grep -q "jsonpath=.{.spec.ports\[0\].nodePort}" <<<"$1"' _ \
	"$(notes --set mode=webhook --set webhook.tls.secretName=s --set webhook.service.nodePort=null)"
# One ReadWriteOnce volume: a file-mode pod on a second control-plane node
# cannot mount it.
# shellcheck disable=SC2016
check "NOTES for file mode warn that it supports one API server" \
	bash -c 'grep -q "one API server" <<<"$1" && grep -q "webhook mode" <<<"$1"' _ "$(notes --set mode=file)"

# Two containers of the pod cannot listen on one port.
check "port collisions are refused" bash -c "for set in 'mode=webhook,webhook.insecureHTTP=true,webhook.port=9090' \
	'ui.enabled=true,ui.port=9090' 'ui.enabled=true,ui.healthPort=9090' 'ui.enabled=true,ui.port=8081'; do
	helm template kbg '$CHART' --set \"\$set\" 2>&1 | grep -q 'are both port' || exit 1
done"
check "a port a mode does not use may repeat another" \
	bash -c "helm template kbg '$CHART' --set mode=file --set webhook.port=9090 >/dev/null"

# The pod's grace period covers the collector's worst shutdown: the webhook
# server waits up to 30s for batches in flight, the final flush up to 30s,
# the metrics server up to 5s.
check "grace periods cover the shutdown: 75s webhook, 45s file and eks" \
	test "$(yq 'select(.kind == "Deployment") | .spec.template.spec.terminationGracePeriodSeconds' <<<"$hook")/$(yq 'select(.kind == "DaemonSet") | .spec.template.spec.terminationGracePeriodSeconds' <<<"$file")/$(yq 'select(.kind == "Deployment") | .spec.template.spec.terminationGracePeriodSeconds' <<<"$eks")" = 75/45/45
# The probes reach metrics on the pod IP whatever the binary's default.
check "the chart sets the metrics address" \
	test "$(yq 'select(.kind == "DaemonSet") | .spec.template.spec.containers[0].args[] | select(. == "--metrics-listen=*")' <<<"$file")" = --metrics-listen=:9090

if [[ $failures -ne 0 ]]; then
	echo "chart-check: $failures check(s) failed"
	exit 1
fi
echo "chart-check: PASS"
