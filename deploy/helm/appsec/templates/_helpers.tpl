{{- define "appsec.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "appsec.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "appsec.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "appsec.labels" -}}
app.kubernetes.io/name: {{ include "appsec.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: security-as-code
{{- end -}}

{{- define "appsec.selectorLabels" -}}
app.kubernetes.io/name: {{ include "appsec.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "appsec.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "appsec.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "appsec.secretName" -}}
{{- if .Values.existingSecret -}}
{{- .Values.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" (include "appsec.fullname" .) -}}
{{- end -}}
{{- end -}}
