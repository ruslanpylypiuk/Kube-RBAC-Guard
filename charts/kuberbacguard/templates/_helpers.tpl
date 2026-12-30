{{/* The values added since chart 0.2.0, with the defaults values.yaml gives
them. `helm upgrade --reuse-values` keeps the values.yaml of the chart the
release was installed from, which has none of them. Every template that renders
includes this first; it fills in what is missing and prints nothing.
hack/chart-upgrade.sh fails for a value that is missing here. */}}
{{- define "kuberbacguard.newValues" -}}
{{- $_ := merge .Values (dict
  "publishSnapshot" false
  "auditPolicy" (dict "configMap" (dict "name" "" "key" "policy.yaml"))
  "central" (dict "enabled" false)
  "database" (dict
    "url" ""
    "passwordSecret" (dict "name" "" "key" "password")
    "caSecret" (dict "name" "" "key" "ca.crt"))
  "webhook" (dict
    "replicas" 1
    "tls" (dict "clientCASecret" (dict "name" "" "key" "ca.crt")))
  "ui" (dict "maxRBACAge" "")) -}}
{{- end -}}

{{- define "kuberbacguard.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "kuberbacguard.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "kuberbacguard.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kuberbacguard.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "kuberbacguard.labels" -}}
{{ include "kuberbacguard.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
kuberbacguard.io/mode: {{ ternary "central" .Values.mode .Values.central.enabled }}
{{- end -}}

{{/* central.enabled is a UI-only install, so it needs no ui.enabled. */}}
{{- define "kuberbacguard.uiEnabled" -}}
{{- if or .Values.ui.enabled .Values.central.enabled }}true{{ end -}}
{{- end -}}

{{/* The UI's own Deployment, with database.url, takes another name so the
collector's selector, which a Deployment cannot change, matches no UI pod. */}}
{{- define "kuberbacguard.uiSelectorLabels" -}}
app.kubernetes.io/name: {{ include "kuberbacguard.name" . }}-ui
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "kuberbacguard.uiLabels" -}}
{{ include "kuberbacguard.uiSelectorLabels" . }}
app.kubernetes.io/component: ui
app.kubernetes.io/part-of: {{ include "kuberbacguard.name" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "kuberbacguard.serviceAccountName" -}}
{{- default (include "kuberbacguard.fullname" .) .Values.serviceAccount.name -}}
{{- end -}}

{{- define "kuberbacguard.claimName" -}}
{{- default (printf "%s-data" (include "kuberbacguard.fullname" .)) .Values.persistence.existingClaim -}}
{{- end -}}

{{- define "kuberbacguard.validate" -}}
{{- if not (has .Values.mode (list "file" "webhook" "eks")) -}}
{{- fail "mode must be file, webhook or eks" -}}
{{- end -}}
{{- if and (eq .Values.mode "eks") (or (not .Values.eks.clusterName) (not .Values.eks.region)) -}}
{{- fail "eks mode needs eks.clusterName and eks.region" -}}
{{- end -}}
{{- if and (eq .Values.mode "webhook") (not .Values.webhook.tls.secretName) (not .Values.webhook.insecureHTTP) -}}
{{- fail "webhook mode needs webhook.tls.secretName, or webhook.insecureHTTP=true" -}}
{{- end -}}
{{- if and .Values.webhook.tls.secretName .Values.webhook.insecureHTTP -}}
{{- fail "webhook.insecureHTTP conflicts with webhook.tls.secretName" -}}
{{- end -}}
{{- if and .Values.webhook.tls.clientCASecret.name .Values.webhook.insecureHTTP -}}
{{- fail "webhook.tls.clientCASecret needs webhook.tls.secretName: plain HTTP has no client certificate" -}}
{{- end -}}
{{- $url := .Values.database.url -}}
{{- $central := .Values.central.enabled -}}
{{- if and $central (not $url) -}}
{{- fail "central.enabled needs database.url: the Postgres database that every cluster's collector writes" -}}
{{- end -}}
{{/* A release that collects into database.url has mode webhook or eks. */}}
{{- if and $central (or (ne .Values.mode "file") (ne .Values.cluster "default") .Values.publishSnapshot) -}}
{{- fail "central.enabled renders no collector, so mode, cluster and publishSnapshot do not apply, and on a collector's release it would remove the collector: install the central page as a release of its own (docs/deploy.md#central-page)" -}}
{{- end -}}
{{- if and $central .Values.auditPolicy.configMap.name -}}
{{- fail "central.enabled renders no collector: set auditPolicy.configMap.name on each cluster's own release, whose collector stores the policy for this page" -}}
{{- end -}}
{{- if $url -}}
{{- if not (regexMatch "^postgres(ql)?://" $url) -}}
{{- fail "database.url must be a postgres:// URL; leave it empty for SQLite on the volume" -}}
{{- end -}}
{{- if or (regexMatch "^postgres(ql)?://[^/?#@]*:[^/?#@]*@" $url) (regexMatch "[?&](ssl)?password=" $url) -}}
{{- fail "database.url holds a password: put it in the Secret named by database.passwordSecret.name, which the pod mounts as a file" -}}
{{- end -}}
{{- if and (eq .Values.mode "file") (not $central) -}}
{{- fail "mode=file cannot write database.url: the collector on every control-plane node would share one cursor. Collect into Postgres with mode=webhook (docs/deploy.md#webhook-mode)" -}}
{{- end -}}
{{- end -}}
{{- if and (eq .Values.mode "webhook") (gt (int .Values.webhook.replicas) 1) (not $url) -}}
{{- fail "webhook.replicas above 1 needs database.url: SQLite on one ReadWriteOnce volume takes one writer" -}}
{{- end -}}
{{- $ports := dict "metrics.port" .Values.metrics.port -}}
{{- if eq .Values.mode "webhook" -}}{{- $_ := set $ports "webhook.port" .Values.webhook.port -}}{{- end -}}
{{- $uiPorts := ternary (dict) $ports (not (empty $url)) -}}
{{- if include "kuberbacguard.uiEnabled" . -}}
{{- $_ := set $uiPorts "ui.port" .Values.ui.port -}}
{{- $_ := set $uiPorts "ui.healthPort" .Values.ui.healthPort -}}
{{- end -}}
{{- range $pod := list $ports $uiPorts -}}
{{- $owner := dict -}}
{{- range $name := keys $pod | sortAlpha -}}
{{- $port := toString (get $pod $name) -}}
{{- if hasKey $owner $port -}}
{{- fail (printf "%s and %s are both port %s: the pod's containers need a port each" (get $owner $port) $name $port) -}}
{{- end -}}
{{- $_ := set $owner $port $name -}}
{{- end -}}
{{- end -}}
{{- if include "kuberbacguard.uiEnabled" . -}}
{{- $a := .Values.ui.auth -}}
{{- if and (has $a.mode (list "basic" "oidc")) (not $a.secretName) -}}
{{- fail (printf "ui.auth.mode=%s needs ui.auth.secretName (keys: htpasswd for basic; oidc-client-secret and session-key for oidc)" $a.mode) -}}
{{- end -}}
{{- $loopbackOnly := true -}}
{{- range $a.proxy.trustedCIDRs -}}{{- if not (has . (list "127.0.0.0/8" "::1/128")) -}}{{- $loopbackOnly = false -}}{{- end -}}{{- end -}}
{{- if eq $a.mode "proxy" -}}
{{- range $a.proxy.trustedCIDRs -}}
{{- if hasSuffix "/0" (trim (toString .)) -}}
{{- fail (printf "ui.auth.proxy.trustedCIDRs %s trusts every address: any pod could set %s and act as anyone; list only the proxy's addresses" . $a.proxy.userHeader) -}}
{{- end -}}
{{- end -}}
{{- if and $loopbackOnly (or (not .Values.ui.extraContainers) (eq (toString .Values.ui.service.targetPort) "ui")) -}}
{{- fail "ui.auth.mode=proxy trusts only loopback: add the proxy to ui.extraContainers and set ui.service.targetPort to its port, or set ui.auth.proxy.trustedCIDRs to an outside proxy's addresses" -}}
{{- end -}}
{{- if and (not $loopbackOnly) (not .Values.networkPolicy.enabled) -}}
{{- fail (printf "ui.auth.mode=proxy trusting addresses beyond loopback needs networkPolicy.enabled, with the proxy in networkPolicy.uiFrom: otherwise every pod with an address in ui.auth.proxy.trustedCIDRs could set %s" $a.proxy.userHeader) -}}
{{- end -}}
{{- end -}}
{{- if eq $a.mode "oidc" -}}
{{- if or (not .Values.ui.externalURL) (not $a.oidc.issuerURL) (not $a.oidc.clientID) -}}
{{- fail "ui.auth.mode=oidc needs ui.externalURL, ui.auth.oidc.issuerURL and ui.auth.oidc.clientID" -}}
{{- end -}}
{{- if not (or $a.oidc.allowedEmails $a.oidc.allowedGroups $a.oidc.allowAny) -}}
{{- fail "ui.auth.mode=oidc admits nobody: set ui.auth.oidc.allowedEmails or allowedGroups, or allowAny=true" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "kuberbacguard.uiListen" -}}
{{- if .Values.ui.listen -}}
{{- .Values.ui.listen -}}
{{- else if or (eq .Values.ui.auth.mode "none") (and (eq .Values.ui.auth.mode "proxy") .Values.ui.extraContainers) -}}
{{- printf "127.0.0.1:%v" .Values.ui.port -}}
{{- else -}}
{{- printf ":%v" .Values.ui.port -}}
{{- end -}}
{{- end -}}

{{/* The UI container: kuberbacguard serve, reading the collector's database.
It runs as 65532 in the collector's group, so it can take SQLite read locks
in -shm. Liveness only: a readiness probe would let an unready UI take the
pod out of the webhook Service. */}}
{{- define "kuberbacguard.uiContainer" -}}
{{- $a := .Values.ui.auth -}}
- name: ui
  image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  args:
    - "serve"
    {{- if .Values.central.enabled }}
    - "--all-clusters"
    {{- else }}
    - {{ printf "--cluster=%s" .Values.cluster | quote }}
    {{- end }}
    {{- include "kuberbacguard.dbArgs" . | trim | nindent 4 }}
    - {{ printf "--listen=%s" (include "kuberbacguard.uiListen" .) | quote }}
    - {{ printf "--health-listen=:%v" .Values.ui.healthPort | quote }}
    - {{ printf "--refresh=%s" .Values.ui.refresh | quote }}
    {{- with .Values.ui.maxRBACAge }}
    - {{ printf "--max-rbac-age=%s" . | quote }}
    {{- end }}
    - {{ printf "--auth=%s" $a.mode | quote }}
    {{- if .Values.ui.readOnly }}
    - "--read-only"
    {{- end }}
    {{- if eq $a.mode "basic" }}
    - "--htpasswd-file=/etc/kuberbacguard/ui/htpasswd"
    {{- else if eq $a.mode "oidc" }}
    - {{ printf "--external-url=%s" .Values.ui.externalURL | quote }}
    - {{ printf "--oidc-issuer-url=%s" $a.oidc.issuerURL | quote }}
    - {{ printf "--oidc-client-id=%s" $a.oidc.clientID | quote }}
    - "--oidc-client-secret-file=/etc/kuberbacguard/ui/oidc-client-secret"
    - "--session-key-file=/etc/kuberbacguard/ui/session-key"
    - {{ printf "--session-ttl=%s" $a.sessionTTL | quote }}
    - {{ printf "--oidc-scopes=%s" (join "," $a.oidc.scopes) | quote }}
    - {{ printf "--oidc-groups-claim=%s" $a.oidc.groupsClaim | quote }}
    {{- with $a.oidc.allowedEmails }}
    - {{ printf "--oidc-allowed-emails=%s" (join "," .) | quote }}
    {{- end }}
    {{- with $a.oidc.allowedGroups }}
    - {{ printf "--oidc-allowed-groups=%s" (join "," .) | quote }}
    {{- end }}
    {{- if $a.oidc.allowAny }}
    - "--oidc-allow-any"
    {{- end }}
    {{- else if eq $a.mode "proxy" }}
    - {{ printf "--proxy-user-header=%s" $a.proxy.userHeader | quote }}
    - {{ printf "--proxy-trusted-cidrs=%s" (join "," $a.proxy.trustedCIDRs) | quote }}
    {{- end }}
  {{- if or .Values.ui.goMemLimit (include "kuberbacguard.dbEnv" .) }}
  env:
    {{- with .Values.ui.goMemLimit }}
    - name: GOMEMLIMIT
      value: {{ . | quote }}
    {{- end }}
    {{- with include "kuberbacguard.dbEnv" . }}
    {{- . | nindent 4 }}
    {{- end }}
  {{- end }}
  ports:
    - name: ui
      containerPort: {{ .Values.ui.port }}
    - name: ui-health
      containerPort: {{ .Values.ui.healthPort }}
  livenessProbe:
    httpGet: {path: /healthz, port: ui-health}
    periodSeconds: 10
    failureThreshold: 3
  securityContext:
    runAsUser: 65532
    runAsGroup: 65532
    runAsNonRoot: true
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop: [ALL]
  {{- with .Values.ui.resources }}
  resources:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  volumeMounts:
    {{- include "kuberbacguard.dbMounts" . | trim | nindent 4 }}
    - name: tmp
      mountPath: /tmp
    {{- if has $a.mode (list "basic" "oidc") }}
    - name: ui-auth
      mountPath: /etc/kuberbacguard/ui
      readOnly: true
    {{- end }}
{{- end -}}

{{/* Every container of the collector's pod: the collector, then the UI and
its extras, which run in their own Deployment with database.url. */}}
{{- define "kuberbacguard.containers" -}}
{{ include "kuberbacguard.container" . }}
{{- if and .Values.ui.enabled (not .Values.database.url) }}
{{ include "kuberbacguard.uiContainers" . }}
{{- end }}
{{- end -}}

{{- define "kuberbacguard.uiContainers" -}}
{{ include "kuberbacguard.uiContainer" . }}
{{- with .Values.ui.extraContainers }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/* The collector container, shared by the DaemonSet and the Deployment.
eks mode mounts nothing but the database and /tmp: the AWS SDK reads its
credentials from the environment and the token files IRSA or Pod Identity
inject. */}}
{{- define "kuberbacguard.container" -}}
- name: collect
  image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  args:
    - "collect"
    - {{ printf "--mode=%s" .Values.mode | quote }}
    - {{ printf "--cluster=%s" .Values.cluster | quote }}
    {{- include "kuberbacguard.dbArgs" . | trim | nindent 4 }}
    - {{ printf "--flush-interval=%s" .Values.flushInterval | quote }}
    - {{ printf "--snapshot-refresh=%s" .Values.snapshotRefresh | quote }}
    {{- if .Values.publishSnapshot }}
    - "--publish-snapshot"
    {{- end }}
    {{- if .Values.auditPolicy.configMap.name }}
    - "--audit-policy-file=/etc/kuberbacguard/audit-policy/policy.yaml"
    {{- end }}
    - {{ printf "--metrics-listen=:%v" .Values.metrics.port | quote }}
    {{- if eq .Values.mode "file" }}
    - {{ printf "--audit-log=%s/%s" (trimSuffix "/" .Values.file.auditLogDir) .Values.file.auditLogFile | quote }}
    - {{ printf "--start=%s" .Values.file.start | quote }}
    - {{ printf "--poll-interval=%s" .Values.file.pollInterval | quote }}
    {{- else if eq .Values.mode "eks" }}
    {{- $e := .Values.eks }}
    - {{ printf "--eks-cluster=%s" $e.clusterName | quote }}
    - {{ printf "--region=%s" $e.region | quote }}
    {{- with $e.logGroup }}
    - {{ printf "--log-group=%s" . | quote }}
    {{- end }}
    - {{ printf "--since=%s" $e.since | quote }}
    - {{ printf "--settle=%s" $e.settle | quote }}
    - {{ printf "--late=%s" $e.late | quote }}
    - {{ printf "--margin=%s" $e.margin | quote }}
    - {{ printf "--quiet-gap=%s" $e.quietGap | quote }}
    - {{ printf "--class-quiet-gap=%s" $e.classQuietGap | quote }}
    - {{ printf "--poll-interval=%s" $e.pollInterval | quote }}
    {{- else }}
    - {{ printf "--listen=:%v" .Values.webhook.port | quote }}
    - {{ printf "--max-body-bytes=%d" (int64 .Values.webhook.maxBodyBytes) | quote }}
    - {{ printf "--max-concurrent-batches=%d" (int64 .Values.webhook.maxConcurrentBatches) | quote }}
    {{- if .Values.webhook.insecureHTTP }}
    - "--insecure-http"
    {{- else }}
    - "--tls-cert-file=/etc/kuberbacguard/tls/tls.crt"
    - "--tls-key-file=/etc/kuberbacguard/tls/tls.key"
    {{- if .Values.webhook.tls.clientCASecret.name }}
    - "--tls-client-ca-file=/etc/kuberbacguard/client-ca/ca.crt"
    {{- end }}
    {{- end }}
    {{- end }}
    {{- range .Values.extraArgs }}
    - {{ . | quote }}
    {{- end }}
  {{- if or .Values.goMemLimit (include "kuberbacguard.dbEnv" .) }}
  env:
    {{- with .Values.goMemLimit }}
    - name: GOMEMLIMIT
      value: {{ . | quote }}
    {{- end }}
    {{- with include "kuberbacguard.dbEnv" . }}
    {{- . | nindent 4 }}
    {{- end }}
  {{- end }}
  ports:
    - name: metrics
      containerPort: {{ .Values.metrics.port }}
    {{- if eq .Values.mode "webhook" }}
    - name: webhook
      containerPort: {{ .Values.webhook.port }}
    {{- end }}
  livenessProbe:
    httpGet: {path: /healthz, port: metrics}
    periodSeconds: 10
    failureThreshold: 3
  readinessProbe:
    httpGet: {path: /healthz, port: metrics}
    periodSeconds: 5
  {{- if and (eq .Values.mode "webhook") .Values.database.url }}
  # On SIGTERM the webhook closes its listener at once, while kube-proxy may
  # still send new connections here. Serving 5s more lets them reach the
  # other collectors instead; a batch refused on its last retry is lost.
  lifecycle:
    preStop:
      sleep: {seconds: 5}
  {{- end }}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop: [ALL]
  {{- with .Values.resources }}
  resources:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  volumeMounts:
    {{- include "kuberbacguard.dbMounts" . | trim | nindent 4 }}
    - name: tmp
      mountPath: /tmp
    {{- if .Values.auditPolicy.configMap.name }}
    - name: audit-policy
      mountPath: /etc/kuberbacguard/audit-policy
      readOnly: true
    {{- end }}
    {{- if eq .Values.mode "file" }}
    - name: audit
      mountPath: {{ .Values.file.auditLogDir }}
      readOnly: true
    {{- else if and (eq .Values.mode "webhook") (not .Values.webhook.insecureHTTP) }}
    - name: tls
      mountPath: /etc/kuberbacguard/tls
      readOnly: true
    {{- if .Values.webhook.tls.clientCASecret.name }}
    - name: client-ca
      mountPath: /etc/kuberbacguard/client-ca
      readOnly: true
    {{- end }}
    {{- end }}
{{- end -}}

{{/* The database: SQLite on the volume, or the Postgres URL with its password
file and CA. The password reaches the pod only as this mounted Secret. */}}
{{- define "kuberbacguard.dbArgs" -}}
{{- if .Values.database.url }}
- {{ printf "--db=%s" .Values.database.url | quote }}
{{- if .Values.database.passwordSecret.name }}
- "--db-password-file=/etc/kuberbacguard/db/password"
{{- end }}
{{- else }}
- "--db=/data/kuberbacguard.db"
{{- end }}
{{- end -}}

{{- define "kuberbacguard.dbEnv" -}}
{{- if and .Values.database.url .Values.database.caSecret.name -}}
- name: PGSSLROOTCERT
  value: /etc/kuberbacguard/db-ca/ca.crt
{{- end -}}
{{- end -}}

{{- define "kuberbacguard.dbMounts" -}}
{{- if .Values.database.url }}
{{- if .Values.database.passwordSecret.name }}
- name: db-password
  mountPath: /etc/kuberbacguard/db
  readOnly: true
{{- end }}
{{- if .Values.database.caSecret.name }}
- name: db-ca
  mountPath: /etc/kuberbacguard/db-ca
  readOnly: true
{{- end }}
{{- else }}
- name: data
  mountPath: /data
{{- end }}
{{- end -}}

{{- define "kuberbacguard.dbVolumes" -}}
{{- $d := .Values.database }}
{{- if $d.url }}
{{- if $d.passwordSecret.name }}
- name: db-password
  secret:
    secretName: {{ $d.passwordSecret.name }}
    defaultMode: 288 # 0440: the pod's group, 65532, reads it
    items:
      - key: {{ $d.passwordSecret.key }}
        path: password
{{- end }}
{{- if $d.caSecret.name }}
- name: db-ca
  secret:
    secretName: {{ $d.caSecret.name }}
    items:
      - key: {{ $d.caSecret.key }}
        path: ca.crt
{{- end }}
{{- else }}
- name: data
  persistentVolumeClaim:
    claimName: {{ include "kuberbacguard.claimName" . }}
{{- end }}
{{- end -}}

{{- define "kuberbacguard.volumes" -}}
{{ include "kuberbacguard.dbVolumes" . | trim }}
- name: tmp
  emptyDir: {}
{{- with .Values.auditPolicy.configMap }}
{{- if .name }}
- name: audit-policy
  configMap:
    name: {{ .name }}
    items:
      - key: {{ .key }}
        path: policy.yaml
{{- end }}
{{- end }}
{{- if eq .Values.mode "file" }}
- name: audit
  hostPath:
    path: {{ .Values.file.auditLogDir }}
    type: Directory
{{- else if and (eq .Values.mode "webhook") (not .Values.webhook.insecureHTTP) }}
- name: tls
  secret:
    secretName: {{ .Values.webhook.tls.secretName }}
{{- with .Values.webhook.tls.clientCASecret }}
{{- if .name }}
- name: client-ca
  secret:
    secretName: {{ .name }}
    items:
      - key: {{ .key }}
        path: ca.crt
{{- end }}
{{- end }}
{{- end }}
{{- if and .Values.ui.enabled (not .Values.database.url) (has .Values.ui.auth.mode (list "basic" "oidc")) }}
{{ include "kuberbacguard.uiAuthVolume" . }}
{{- end }}
{{- end -}}

{{- define "kuberbacguard.uiAuthVolume" -}}
- name: ui-auth
  secret:
    secretName: {{ .Values.ui.auth.secretName }}
{{- end -}}
