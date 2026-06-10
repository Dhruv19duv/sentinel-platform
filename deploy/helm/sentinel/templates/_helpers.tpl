{{- /* SENTINEL Platform — Helm Template Helpers */ -}}

{{- define "sentinel.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "sentinel.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "sentinel.labels" -}}
helm.sh/chart: {{ include "sentinel.name" . }}-{{ .Chart.Version | replace "+" "_" }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion }}
app.kubernetes.io/part-of: sentinel
{{- end }}

{{- define "sentinel.moduleLabels" -}}
{{ include "sentinel.labels" . }}
app.kubernetes.io/component: {{ .component }}
sentinel.io/module: {{ .module }}
{{- end }}

{{- define "sentinel.image" -}}
{{- $registry := .Values.global.imageRegistry | default "sentinel" -}}
{{- $tag := .Values.global.imageTag | default .Chart.AppVersion -}}
{{- printf "%s/%s:%s" $registry .image $tag -}}
{{- end }}

{{- define "sentinel.secret" -}}
{{- if .Values.secrets }}
{{- index .Values.secrets .key | b64enc | quote }}
{{- else }}
{{- "" }}
{{- end }}
{{- end }}

{{- define "sentinel.probe" -}}
httpGet:
  path: {{ .path }}
  port: {{ .port }}
initialDelaySeconds: {{ .initialDelaySeconds | default 10 }}
periodSeconds: {{ .periodSeconds | default 15 }}
timeoutSeconds: {{ .timeoutSeconds | default 5 }}
failureThreshold: {{ .failureThreshold | default 3 }}
{{- end }}
