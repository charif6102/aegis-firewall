{{- define "aegis.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "aegis.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "aegis.labels" -}}
app.kubernetes.io/name: {{ include "aegis.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "aegis.selectorLabels" -}}
app.kubernetes.io/name: {{ include "aegis.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "aegis.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "aegis.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Control plane and web use their own app.kubernetes.io/name, so the engine's
     selector (name=aegis) never matches their pods. */}}
{{- define "aegis.cp.fullname" -}}
{{- printf "%s-control-plane" (include "aegis.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "aegis.cp.selectorLabels" -}}
app.kubernetes.io/name: {{ include "aegis.name" . }}-control-plane
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: control-plane
{{- end -}}

{{- define "aegis.web.fullname" -}}
{{- printf "%s-web" (include "aegis.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "aegis.web.selectorLabels" -}}
app.kubernetes.io/name: {{ include "aegis.name" . }}-web
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: web
{{- end -}}

{{- define "aegis.commonLabels" -}}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "aegis.worker.fullname" -}}
{{- printf "%s-worker" (include "aegis.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "aegis.worker.selectorLabels" -}}
app.kubernetes.io/name: {{ include "aegis.name" . }}-worker
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: worker
{{- end -}}

{{/* Spread replicas over zones and nodes (best effort: never blocks scheduling). Arg: selector labels. */}}
{{- define "aegis.spread" -}}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: topology.kubernetes.io/zone
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels: {{- . | nindent 8 }}
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels: {{- . | nindent 8 }}
{{- end -}}

{{/* Engine settings shared by the API and worker deployments. */}}
{{- define "aegis.engineEnv" -}}
- { name: AEGIS_POLICY_PATH, value: /app/policies }
- { name: AEGIS_PLANNER, value: {{ .Values.config.planner | quote }} }
- { name: AEGIS_QUARANTINE, value: {{ .Values.config.quarantine | quote }} }
- { name: AEGIS_TOOLS, value: {{ .Values.config.tools | quote }} }
- { name: AEGIS_LISTS, value: {{ .Values.config.lists | quote }} }
- { name: AEGIS_RATE_LIMIT_RPS, value: {{ .Values.config.rateLimitRps | quote }} }
- { name: AEGIS_RATE_LIMIT_BURST, value: {{ .Values.config.rateLimitBurst | quote }} }
- { name: AEGIS_LOG_LEVEL, value: {{ .Values.config.logLevel | quote }} }
- { name: AEGIS_MCP_ALLOWED_HOSTS, value: {{ .Values.config.mcpAllowedHosts | quote }} }
- { name: AEGIS_WORKER_CONCURRENCY, value: {{ .Values.config.workerConcurrency | quote }} }
- { name: AEGIS_LEASE_SECONDS, value: {{ .Values.config.leaseSeconds | quote }} }
- { name: AEGIS_RETENTION_DAYS, value: {{ .Values.config.retentionDays | quote }} }
- { name: AEGIS_SHIELD, value: {{ .Values.config.shield | quote }} }
- { name: AEGIS_SHIELD_JUDGE, value: {{ .Values.config.shieldJudge | quote }} }
- { name: AEGIS_SHIELD_ESCALATE, value: {{ .Values.config.shieldEscalate | quote }} }
- { name: AEGIS_TOOL_PINNING, value: {{ .Values.config.toolPinning | quote }} }
- { name: AEGIS_REDACT_EVENTS, value: {{ .Values.config.redactEvents | quote }} }
- { name: AEGIS_ALIGNMENT_JUDGE, value: {{ .Values.config.alignmentJudge | quote }} }
- name: POD_NAME
  valueFrom: { fieldRef: { fieldPath: metadata.name } }
{{- if .Values.config.otelEndpoint }}
- { name: OTEL_EXPORTER_OTLP_ENDPOINT, value: {{ .Values.config.otelEndpoint | quote }} }
- { name: OTEL_SERVICE_NAME, value: aegis }
{{- end }}
{{- if .Values.store.url }}
- { name: AEGIS_STORE_URL, value: {{ .Values.store.url | quote }} }
{{- else }}
- name: AEGIS_STORE_URL
  valueFrom:
    secretKeyRef: { name: {{ include "aegis.storeSecret" . }}, key: {{ include "aegis.storeKey" . }} }
{{- end }}
{{- if .Values.redis.url }}
- { name: AEGIS_REDIS_URL, value: {{ .Values.redis.url | quote }} }
{{- else if .Values.redis.existingSecret }}
- name: AEGIS_REDIS_URL
  valueFrom:
    secretKeyRef: { name: {{ .Values.redis.existingSecret }}, key: {{ .Values.redis.urlKey }} }
{{- else if .Values.valkey.enabled }}
- name: VALKEY_PASSWORD
  valueFrom: { secretKeyRef: { name: {{ .Values.valkey.existingSecret }}, key: password } }
- { name: AEGIS_REDIS_URL, value: "redis://:$(VALKEY_PASSWORD)@{{ include "aegis.fullname" . }}-valkey:6379/0" }
{{- end }}
{{- end -}}

{{/* With the bundled CloudNativePG cluster, the engine reads the URI from the secret CNPG generates. */}}
{{- define "aegis.storeSecret" -}}
{{- if .Values.postgres.cnpg.enabled -}}{{ include "aegis.fullname" . }}-pg-app{{- else -}}{{ .Values.store.existingSecret }}{{- end -}}
{{- end -}}
{{- define "aegis.storeKey" -}}
{{- if .Values.postgres.cnpg.enabled -}}uri{{- else -}}{{ .Values.store.urlKey }}{{- end -}}
{{- end -}}
