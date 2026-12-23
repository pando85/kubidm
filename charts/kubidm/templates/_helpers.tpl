{{/* Chart name. */}}
{{- define "kubidm.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Fully qualified app name. */}}
{{- define "kubidm.fullname" -}}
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

{{- define "kubidm.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "kubidm.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kubidm.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "kubidm.labels" -}}
helm.sh/chart: {{ include "kubidm.chart" . }}
{{ include "kubidm.selectorLabels" . }}
app.kubernetes.io/version: {{ include "kubidm.imageTag" . | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/component: server
{{- end }}

{{- define "kubidm.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "kubidm.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* Image tag: explicit tag, else appVersion, else "devel" for -dev versions. */}}
{{- define "kubidm.imageTag" -}}
{{- if .Values.image.tag }}
{{- .Values.image.tag }}
{{- else if contains "-dev" .Chart.AppVersion }}
{{- "devel" }}
{{- else }}
{{- .Chart.AppVersion }}
{{- end }}
{{- end }}

{{- define "kubidm.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (include "kubidm.imageTag" .) }}
{{- end }}
{{- end }}

{{- define "kubidm.origin" -}}
{{- default (printf "https://%s" .Values.domain) .Values.origin }}
{{- end }}

{{/* Name of the TLS secret mounted at /tls, empty when none. */}}
{{- define "kubidm.tlsSecretName" -}}
{{- if .Values.tls.existingSecret }}
{{- .Values.tls.existingSecret }}
{{- else if or .Values.tls.certManager.enabled (include "kubidm.generateConfig" .) }}
{{- printf "%s-tls" (include "kubidm.fullname" .) }}
{{- end }}
{{- end }}

{{/* True when the chart generates a self-signed certificate. */}}
{{- define "kubidm.selfSignedTls" -}}
{{- if and (include "kubidm.generateConfig" .) (not .Values.tls.existingSecret) (not .Values.tls.certManager.enabled) }}true{{- end }}
{{- end }}

{{/* Name of the ConfigMap holding server.toml, empty when the volume's /data/server.toml is used. */}}
{{- define "kubidm.configMapName" -}}
{{- if .Values.config.existingConfigMap }}
{{- .Values.config.existingConfigMap }}
{{- else if not .Values.config.fromPersistentVolume }}
{{- printf "%s-config" (include "kubidm.fullname" .) }}
{{- end }}
{{- end }}

{{- define "kubidm.generateConfig" -}}
{{- if and (not .Values.config.existingConfigMap) (not .Values.config.fromPersistentVolume) }}true{{- end }}
{{- end }}

{{/* Validate values that would otherwise produce a broken deployment. */}}
{{- define "kubidm.validate" -}}
{{- if gt (int .Values.replicaCount) 1 }}
{{- fail "replicaCount must be 0 or 1: replicated Kubidm needs per-node replication configuration that this chart does not generate" }}
{{- end }}
{{- if and .Values.config.existingConfigMap .Values.config.fromPersistentVolume }}
{{- fail "set only one of config.existingConfigMap and config.fromPersistentVolume" }}
{{- end }}
{{- if and .Values.tls.certManager.enabled (not .Values.tls.existingSecret) (not .Values.tls.certManager.issuerRef.name) }}
{{- fail "tls.certManager.issuerRef.name is required when tls.certManager.enabled is true" }}
{{- end }}
{{- if and .Values.config.fromPersistentVolume (not .Values.persistence.enabled) }}
{{- fail "config.fromPersistentVolume requires persistence.enabled" }}
{{- end }}
{{- $backup := .Values.config.onlineBackup }}
{{- if and (include "kubidm.generateConfig" .) (not $backup.enabled) (or $backup.s3.enabled $backup.metrics.enabled) }}
{{- fail "config.onlineBackup.s3 and config.onlineBackup.metrics require config.onlineBackup.enabled" }}
{{- end }}
{{- if include "kubidm.generateConfig" . }}
{{- $encryption := $backup.encryption | default dict }}
{{- if $encryption.enabled }}
{{- if not $backup.enabled }}
{{- fail "config.onlineBackup.encryption requires config.onlineBackup.enabled" }}
{{- end }}
{{- if not (and $encryption.secret.name $encryption.secret.key) }}
{{- fail "config.onlineBackup.encryption.secret.name and key are required when config.onlineBackup.encryption.enabled is true" }}
{{- end }}
{{- if not (has $encryption.type (list "passphrase" "key")) }}
{{- fail "config.onlineBackup.encryption.type must be passphrase or key" }}
{{- end }}
{{- if contains "[online_backup.encryption" (.Values.config.extra | default "") }}
{{- fail "set only one of config.onlineBackup.encryption and an [online_backup.encryption] table in config.extra" }}
{{- end }}
{{- end }}
{{- if and .Values.ingress.enabled $backup.enabled $backup.metrics.enabled (not $backup.metrics.tokenSecret.name) (not $backup.metrics.allowUnauthenticatedIngress) }}
{{- fail "the Ingress would serve /metrics to everyone: set config.onlineBackup.metrics.tokenSecret.name, or accept it with config.onlineBackup.metrics.allowUnauthenticatedIngress" }}
{{- end }}
{{- end }}
{{- $images := (.Values.branding | default dict).images | default dict }}
{{- if and (or $images.logo $images.logoDark $images.favicon) (not $images.existingConfigMap) }}
{{- fail "branding.images.logo, logoDark and favicon require branding.images.existingConfigMap" }}
{{- end }}
{{- end }}
