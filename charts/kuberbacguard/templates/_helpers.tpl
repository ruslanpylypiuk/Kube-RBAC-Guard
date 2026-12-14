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
{{- if not (has .Values.mode (list "file" "webhook")) -}}
{{- fail "mode must be file or webhook" -}}
{{- end -}}
{{- if and (eq .Values.mode "webhook") (not .Values.webhook.tls.secretName) (not .Values.webhook.insecureHTTP) -}}
{{- fail "webhook mode needs webhook.tls.secretName, or webhook.insecureHTTP=true" -}}
{{- end -}}
{{- if and .Values.webhook.tls.secretName .Values.webhook.insecureHTTP -}}
{{- fail "webhook.insecureHTTP conflicts with webhook.tls.secretName" -}}
{{- end -}}
{{- end -}}

{{/* The collector container, shared by the DaemonSet and the Deployment. */}}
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
    {{- else if not .Values.webhook.insecureHTTP }}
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
{{- else if not .Values.webhook.insecureHTTP }}
- name: tls
  secret:
    secretName: {{ .Values.webhook.tls.secretName }}
{{- end }}
{{- end -}}
