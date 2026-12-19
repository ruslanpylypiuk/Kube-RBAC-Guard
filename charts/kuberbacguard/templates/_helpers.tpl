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
kuberbacguard.io/mode: {{ .Values.mode }}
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
{{- $ports := dict "metrics.port" .Values.metrics.port -}}
{{- if eq .Values.mode "webhook" -}}{{- $_ := set $ports "webhook.port" .Values.webhook.port -}}{{- end -}}
{{- if .Values.ui.enabled -}}
{{- $_ := set $ports "ui.port" .Values.ui.port -}}
{{- $_ := set $ports "ui.healthPort" .Values.ui.healthPort -}}
{{- end -}}
{{- $owner := dict -}}
{{- range $name := keys $ports | sortAlpha -}}
{{- $port := toString (get $ports $name) -}}
{{- if hasKey $owner $port -}}
{{- fail (printf "%s and %s are both port %s: the pod's containers need a port each" (get $owner $port) $name $port) -}}
{{- end -}}
{{- $_ := set $owner $port $name -}}
{{- end -}}
{{- if .Values.ui.enabled -}}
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
    - {{ printf "--cluster=%s" .Values.cluster | quote }}
    - "--db=/data/kuberbacguard.db"
    - {{ printf "--listen=%s" (include "kuberbacguard.uiListen" .) | quote }}
    - {{ printf "--health-listen=:%v" .Values.ui.healthPort | quote }}
    - {{ printf "--refresh=%s" .Values.ui.refresh | quote }}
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
  {{- with .Values.ui.goMemLimit }}
  env:
    - name: GOMEMLIMIT
      value: {{ . | quote }}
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
    - name: data
      mountPath: /data
    - name: tmp
      mountPath: /tmp
    {{- if has $a.mode (list "basic" "oidc") }}
    - name: ui-auth
      mountPath: /etc/kuberbacguard/ui
      readOnly: true
    {{- end }}
{{- end -}}

{{/* Every container of the pod: the collector, then the UI and its extras. */}}
{{- define "kuberbacguard.containers" -}}
{{ include "kuberbacguard.container" . }}
{{- if .Values.ui.enabled }}
{{ include "kuberbacguard.uiContainer" . }}
{{- with .Values.ui.extraContainers }}
{{ toYaml . }}
{{- end }}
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
    - "--db=/data/kuberbacguard.db"
    - {{ printf "--flush-interval=%s" .Values.flushInterval | quote }}
    - {{ printf "--snapshot-refresh=%s" .Values.snapshotRefresh | quote }}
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
    {{- end }}
    {{- end }}
    {{- range .Values.extraArgs }}
    - {{ . | quote }}
    {{- end }}
  {{- with .Values.goMemLimit }}
  env:
    - name: GOMEMLIMIT
      value: {{ . | quote }}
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
    - name: data
      mountPath: /data
    - name: tmp
      mountPath: /tmp
    {{- if eq .Values.mode "file" }}
    - name: audit
      mountPath: {{ .Values.file.auditLogDir }}
      readOnly: true
    {{- else if and (eq .Values.mode "webhook") (not .Values.webhook.insecureHTTP) }}
    - name: tls
      mountPath: /etc/kuberbacguard/tls
      readOnly: true
    {{- end }}
{{- end -}}

{{- define "kuberbacguard.volumes" -}}
- name: data
  persistentVolumeClaim:
    claimName: {{ include "kuberbacguard.claimName" . }}
- name: tmp
  emptyDir: {}
{{- if eq .Values.mode "file" }}
- name: audit
  hostPath:
    path: {{ .Values.file.auditLogDir }}
    type: Directory
{{- else if and (eq .Values.mode "webhook") (not .Values.webhook.insecureHTTP) }}
- name: tls
  secret:
    secretName: {{ .Values.webhook.tls.secretName }}
{{- end }}
{{- if and .Values.ui.enabled (has .Values.ui.auth.mode (list "basic" "oidc")) }}
- name: ui-auth
  secret:
    secretName: {{ .Values.ui.auth.secretName }}
{{- end }}
{{- end -}}
