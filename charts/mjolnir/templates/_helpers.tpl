{{/* Names, labels and images come from the zollo-app library chart (zollo/platform). */}}
{{- define "mjolnir.fullname" -}}{{ include "zollo-app.fullname" . }}{{- end }}
{{- define "mjolnir.labels" -}}{{ include "zollo-app.labels" . }}{{- end }}
{{/* Selector labels for one component: include "mjolnir.selectorLabels" (list . "backend") */}}
{{- define "mjolnir.selectorLabels" -}}{{ include "zollo-app.selectorLabels" . }}{{- end }}
{{- define "mjolnir.backendImage" -}}{{ include "zollo-app.image" (list . .Values.image.backend) }}{{- end }}
{{- define "mjolnir.frontendImage" -}}{{ include "zollo-app.image" (list . .Values.image.frontend) }}{{- end }}

{{- define "mjolnir.secretName" -}}
{{- .Values.existingSecret | default (printf "%s-secrets" (include "mjolnir.fullname" .)) }}
{{- end }}

{{- define "mjolnir.keysClaim" -}}
{{- .Values.keys.persistence.existingClaim | default (printf "%s-keys" (include "mjolnir.fullname" .)) }}
{{- end }}

{{- define "mjolnir.postgresHost" -}}
{{- if .Values.postgresql.enabled }}
{{- printf "%s-postgres" (include "mjolnir.fullname" .) }}
{{- else }}
{{- required "externalDatabase.host is required when postgresql.enabled is false" .Values.externalDatabase.host }}
{{- end }}
{{- end }}

{{- define "mjolnir.postgresPort" -}}
{{- if .Values.postgresql.enabled }}5432{{ else }}{{ .Values.externalDatabase.port }}{{ end }}
{{- end }}

{{- define "mjolnir.postgresUser" -}}
{{- if .Values.postgresql.enabled }}{{ .Values.postgresql.user }}{{ else }}{{ .Values.externalDatabase.user }}{{ end }}
{{- end }}

{{- define "mjolnir.postgresDatabase" -}}
{{- if .Values.postgresql.enabled }}{{ .Values.postgresql.database }}{{ else }}{{ .Values.externalDatabase.database }}{{ end }}
{{- end }}

{{/* envFrom shared by the backend and its migration init container */}}
{{- define "mjolnir.envFrom" -}}
- configMapRef:
    name: {{ include "mjolnir.fullname" . }}-config
- secretRef:
    name: {{ include "mjolnir.secretName" . }}
{{- end }}

{{/* Restart pods when the chart-managed config or secret changes */}}
{{- define "mjolnir.configChecksum" -}}
checksum/config: {{ include (print $.Template.BasePath "/configmap.yaml") . | sha256sum }}
{{- if not .Values.existingSecret }}
checksum/secret: {{ include (print $.Template.BasePath "/secret.yaml") . | sha256sum }}
{{- end }}
{{- end }}
