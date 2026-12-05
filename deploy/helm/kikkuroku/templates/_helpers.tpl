{{/* The chart's name. */}}
{{- define "kikkuroku.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* The release's resource name; short enough for a migrate job's suffix. */}}
{{- define "kikkuroku.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 40 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 40 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 40 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "kikkuroku.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "kikkuroku.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Selects the server's pods. */}}
{{- define "kikkuroku.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kikkuroku.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
{{- end }}

{{- define "kikkuroku.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "kikkuroku.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "kikkuroku.secretName" -}}
{{- default (include "kikkuroku.fullname" .) .Values.secret.existingSecret }}
{{- end }}

{{- define "kikkuroku.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{/* Where the secret's keys are mounted. */}}
{{- define "kikkuroku.secretsPath" -}}
/run/secrets/kikkuroku
{{- end }}

{{/* Whether a key of a Transit engine wraps the data keys. */}}
{{- define "kikkuroku.transit" -}}
{{- if and .Values.encryption.enabled .Values.encryption.transit.address }}true{{ end }}
{{- end }}

{{- define "kikkuroku.awsKms" -}}
{{- if and .Values.encryption.enabled .Values.encryption.awsKms.key }}true{{ end }}
{{- end }}

{{- define "kikkuroku.gcpKms" -}}
{{- if and .Values.encryption.enabled .Values.encryption.gcpKms.key }}true{{ end }}
{{- end }}

{{- define "kikkuroku.azureKeyVault" -}}
{{- if and .Values.encryption.enabled .Values.encryption.azureKeyVault.vault }}true{{ end }}
{{- end }}

{{/* Where the token the pods present to Microsoft Entra ID is mounted. */}}
{{- define "kikkuroku.azureTokenPath" -}}
/var/run/secrets/azure
{{- end }}

{{/* Whether a service outside the release holds the key encryption key. */}}
{{- define "kikkuroku.externalKey" -}}
{{- $sources := compact (list (include "kikkuroku.transit" .) (include "kikkuroku.awsKms" .) (include "kikkuroku.gcpKms" .) (include "kikkuroku.azureKeyVault" .)) }}
{{- if gt (len $sources) 1 }}
{{- fail "set one of encryption.transit.address, encryption.awsKms.key, encryption.gcpKms.key and encryption.azureKeyVault.vault" }}
{{- end }}
{{- if $sources }}true{{ end }}
{{- end }}

{{/* Where the token the pods assume the AWS role with is mounted. */}}
{{- define "kikkuroku.awsTokenPath" -}}
/var/run/secrets/aws
{{- end }}

{{/* Where the token the pods log in to the Transit engine with is mounted. */}}
{{- define "kikkuroku.transitTokenPath" -}}
/var/run/secrets/openbao
{{- end }}

{{/* Where the authority of the Transit engine's certificate is mounted. */}}
{{- define "kikkuroku.transitCaPath" -}}
/run/secrets/openbao-ca
{{- end }}

{{- define "kikkuroku.configPath" -}}
/etc/kikkuroku
{{- end }}

{{/* The server's configuration file: `config` with the settings the chart owns. */}}
{{- define "kikkuroku.config" -}}
{{- $secrets := include "kikkuroku.secretsPath" . }}
{{- $storage := dict "kind" "postgres" "url" (printf "file:%s/database-url" $secrets) "migrations" (ternary "verify" "apply" .Values.migrations.job) }}
{{- if .Values.encryption.enabled }}
{{- $key := dict "id" (toString .Values.encryption.keyId) "file" (printf "%s/key-encryption-key" $secrets) }}
{{- with .Values.encryption.transit }}
{{- if .address }}
{{- $auth := dict "method" "jwt" "mount" .authMount "role" .role "jwt_file" (printf "%s/token" (include "kikkuroku.transitTokenPath" $)) }}
{{- $transit := dict "address" .address "mount" .mount "key" .key "auth" $auth }}
{{- with .namespace }}{{ $_ := set $transit "namespace" . }}{{ end }}
{{- if .caSecret }}{{ $_ := set $transit "ca_file" (printf "%s/ca.crt" (include "kikkuroku.transitCaPath" $)) }}{{ end }}
{{- $key = dict "id" (toString $.Values.encryption.keyId) "transit" $transit }}
{{- end }}
{{- end }}
{{- with .Values.encryption.awsKms }}
{{- if .key }}
{{- $credentials := dict "method" "web_identity" "role_arn" (required "encryption.awsKms.roleArn is required with an AWS KMS key" .roleArn) "token_file" (printf "%s/token" (include "kikkuroku.awsTokenPath" $)) }}
{{- $kms := dict "key" .key "region" (required "encryption.awsKms.region is required with an AWS KMS key" .region) "credentials" $credentials }}
{{- with .endpoint }}{{ $_ := set $kms "endpoint" . }}{{ end }}
{{- $key = dict "id" (toString $.Values.encryption.keyId) "aws_kms" $kms }}
{{- end }}
{{- end }}
{{- with .Values.encryption.gcpKms }}
{{- if .key }}
{{- $kms := dict "key" .key "credentials" (dict "method" "metadata") }}
{{- with .endpoint }}{{ $_ := set $kms "endpoint" . }}{{ end }}
{{- $key = dict "id" (toString $.Values.encryption.keyId) "gcp_kms" $kms }}
{{- end }}
{{- end }}
{{- with .Values.encryption.azureKeyVault }}
{{- if .vault }}
{{- $credentials := dict "method" "workload_identity" "tenant_id" (required "encryption.azureKeyVault.tenantId is required with a key vault" .tenantId) "client_id" (required "encryption.azureKeyVault.clientId is required with a key vault" .clientId) "token_file" (printf "%s/token" (include "kikkuroku.azureTokenPath" $)) }}
{{- $vault := dict "vault" .vault "key" .key "credentials" $credentials }}
{{- with .resource }}{{ $_ := set $vault "resource" . }}{{ end }}
{{- $key = dict "id" (toString $.Values.encryption.keyId) "azure_key_vault" $vault }}
{{- end }}
{{- end }}
{{- $_ := set $storage "encryption" (dict "key" $key) }}
{{- end }}
{{- $management := dict "bind" "0.0.0.0:9000" }}
{{- with include "kikkuroku.metricsTokenKey" . }}
{{- $_ := set $management "metrics_token" (printf "file:%s/%s" $secrets .) }}
{{- end }}
{{- $owned := dict "http" (dict "bind" "0.0.0.0:8080") "management" $management "storage" $storage "bootstrap" (dict "admin_username" .Values.bootstrap.adminUsername) }}
{{- $sized := dict "storage" (dict "pool" (dict "max_connections" (include "kikkuroku.poolSize" . | int))) }}
{{- mergeOverwrite $sized (deepCopy .Values.config) $owned | toPrettyJson }}
{{- end }}

{{/* Connections per pod, so every pod that may run at once stays within `database.maxConnections`. */}}
{{- define "kikkuroku.poolSize" -}}
{{- $replicas := ternary .Values.autoscaling.maxReplicas .Values.replicaCount .Values.autoscaling.enabled }}
{{- $pods := add $replicas 1 (ternary 1 0 .Values.migrations.job) }}
{{- max 1 (sub (div (int .Values.database.maxConnections) $pods) 1) }}
{{- end }}

{{/* The pod security context and the container one, shared by the server, the job and tests. */}}
{{- define "kikkuroku.podSecurityContext" -}}
{{- toYaml .Values.podSecurityContext }}
{{- end }}

{{- define "kikkuroku.securityContext" -}}
{{- toYaml .Values.securityContext }}
{{- end }}

{{/* The secret's volume. */}}
{{- define "kikkuroku.secretVolume" -}}
- name: secrets
  secret:
    secretName: {{ include "kikkuroku.secretName" . }}
    defaultMode: 0440
{{- end }}

{{/* The secret's key holding the bearer token `/metrics` asks for, when one is set. */}}
{{- define "kikkuroku.metricsTokenKey" -}}
{{- if .Values.metrics.tokenKey }}
{{- .Values.metrics.tokenKey }}
{{- else if and .Values.secret.metricsToken .Values.secret.existingSecret }}
{{- fail "secret.metricsToken is not stored when secret.existingSecret names a secret, which would leave /metrics open: put the token into that secret and name its key in metrics.tokenKey" }}
{{- else if .Values.secret.metricsToken }}
{{- "metrics-token" }}
{{- end }}
{{- end }}

{{/* The secret's key holding the URL the migrate job connects with, when it is not the pods' own. */}}
{{- define "kikkuroku.migrationUrlKey" -}}
{{- if .Values.migrations.databaseUrlKey }}
{{- .Values.migrations.databaseUrlKey }}
{{- else if and .Values.secret.migrationDatabaseUrl (not .Values.secret.existingSecret) }}
{{- "migration-database-url" }}
{{- end }}
{{- end }}

{{/* The migrate job's pod template; the job's name carries its hash, a job's template being immutable. */}}
{{- define "kikkuroku.migrateTemplate" -}}
metadata:
  labels:
    {{- include "kikkuroku.labels" . | nindent 4 }}
    app.kubernetes.io/component: migrate
spec:
  restartPolicy: Never
  serviceAccountName: {{ include "kikkuroku.serviceAccountName" . }}
  automountServiceAccountToken: false
  enableServiceLinks: false
  {{- with .Values.imagePullSecrets }}
  imagePullSecrets:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  securityContext:
    {{- include "kikkuroku.podSecurityContext" . | nindent 4 }}
  {{- with .Values.nodeSelector }}
  nodeSelector:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with .Values.tolerations }}
  tolerations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  containers:
    - name: migrate
      image: {{ include "kikkuroku.image" . }}
      imagePullPolicy: {{ .Values.image.pullPolicy }}
      args:
        - migrate
      env:
        - name: KC_CONFIG
          value: {{ include "kikkuroku.configPath" . }}/kikkuroku.json
        {{- with include "kikkuroku.migrationUrlKey" . }}
        - name: KC_STORAGE__URL
          value: file:{{ include "kikkuroku.secretsPath" $ }}/{{ . }}
        {{- end }}
      resources:
        {{- toYaml .Values.migrations.resources | nindent 8 }}
      securityContext:
        {{- include "kikkuroku.securityContext" . | nindent 8 }}
      volumeMounts:
        - name: config
          mountPath: {{ include "kikkuroku.configPath" . }}
          readOnly: true
        - name: secrets
          mountPath: {{ include "kikkuroku.secretsPath" . }}
          readOnly: true
  volumes:
    - name: config
      configMap:
        name: {{ include "kikkuroku.fullname" . }}
    {{- include "kikkuroku.secretVolume" . | nindent 4 }}
{{- end }}
