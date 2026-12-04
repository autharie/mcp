{{- define "autharie-mcp.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "autharie-mcp.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name (include "autharie-mcp.name" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "autharie-mcp.gatewayName" -}}
{{- printf "%s-gateway" (include "autharie-mcp.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "autharie-mcp.serverName" -}}
{{- printf "%s-server" (include "autharie-mcp.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "autharie-mcp.selectorLabels" -}}
app.kubernetes.io/name: {{ include "autharie-mcp.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "autharie-mcp.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "autharie-mcp.selectorLabels" . }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
app.kubernetes.io/part-of: autharie
{{- end }}

{{- define "autharie-mcp.tag" -}}
{{- .Values.image.tag | default .Chart.AppVersion -}}
{{- end }}

{{- define "autharie-mcp.image" -}}
{{- printf "%s/%s:%s" (.root.Values.image.registry | trimSuffix "/") .name (include "autharie-mcp.tag" .root) -}}
{{- end }}

{{- define "autharie-mcp.pullPolicy" -}}
{{- if .Values.image.pullPolicy -}}
{{- .Values.image.pullPolicy -}}
{{- else if eq (include "autharie-mcp.tag" .) "latest" -}}
Always
{{- else -}}
IfNotPresent
{{- end -}}
{{- end }}

{{- define "autharie-mcp.realmUrl" -}}
{{- .Values.config.realmUrl | default .Values.config.issuer | trimSuffix "/" -}}
{{- end }}

{{- define "autharie-mcp.validate" -}}
{{- range $key := list "canonicalUri" "issuer" "audience" "apiUrl" }}
{{- if not (index $.Values.config $key) }}
{{- fail (printf "config.%s is required" $key) }}
{{- end }}
{{- end }}
{{- if not .Values.gateway.existingSecret }}
{{- fail "gateway.existingSecret is required: it holds the mcp-gateway client secret" }}
{{- end }}
{{- if not (has .Values.config.access.mode (list "open" "approval")) }}
{{- fail "config.access.mode is open or approval" }}
{{- end }}
{{- end }}
