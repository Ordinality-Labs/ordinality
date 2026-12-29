{{- define "ordinality-appliance.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ordinality-appliance.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "ordinality-appliance.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ordinality-appliance.labels" -}}
helm.sh/chart: {{ include "ordinality-appliance.chart" . }}
app.kubernetes.io/name: {{ include "ordinality-appliance.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "ordinality-appliance.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ordinality-appliance.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "ordinality-appliance.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}

{{- define "ordinality-appliance.postgresSecretName" -}}
{{- if .Values.postgres.existingSecret -}}
{{- .Values.postgres.existingSecret -}}
{{- else -}}
{{- printf "%s-postgres" (include "ordinality-appliance.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "ordinality-appliance.oidcJwksSecretName" -}}
{{- if .Values.oidc.existingJwksSecret -}}
{{- .Values.oidc.existingJwksSecret -}}
{{- else -}}
{{- printf "%s-oidc-jwks" (include "ordinality-appliance.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "ordinality-appliance.pvcName" -}}
{{- if .Values.persistence.existingClaim -}}
{{- .Values.persistence.existingClaim -}}
{{- else -}}
{{- printf "%s-state" (include "ordinality-appliance.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "ordinality-appliance.licenseSecretName" -}}
{{- $existing := ((.Values.license).existingSecret | default "" | toString | trim) -}}
{{- if $existing -}}
{{- $existing -}}
{{- else if ne (((.Values.license).inlineText | default "" | toString | trim)) "" -}}
{{- printf "%s-license" (include "ordinality-appliance.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "ordinality-appliance.licenseFilePath" -}}
{{- $mountPath := (((.Values.license).mountPath | default "/etc/ordinality/license") | toString | trimSuffix "/") -}}
{{- $secretKey := (((.Values.license).secretKey | default "license.txt") | toString | trim) -}}
{{- printf "%s/%s" $mountPath (default "license.txt" $secretKey) -}}
{{- end -}}

{{- define "ordinality-appliance.validateLicense" -}}
{{- $hasExisting := ne (((.Values.license).existingSecret | default "" | toString | trim)) "" -}}
{{- $hasInline := ne (((.Values.license).inlineText | default "" | toString | trim)) "" -}}
{{- $isPilot := (.Values.license).localEvaluationPilot | default false -}}
{{- if and $isPilot (or $hasExisting $hasInline) -}}
{{- fail "license configuration conflict: license.localEvaluationPilot=true cannot be combined with license.existingSecret or license.inlineText" -}}
{{- end -}}
{{- if not (or $hasExisting $hasInline $isPilot) -}}
{{- fail "license configuration required: set license.existingSecret, license.inlineText, or (for non-production local evaluation only) license.localEvaluationPilot=true" -}}
{{- end -}}
{{- end -}}
