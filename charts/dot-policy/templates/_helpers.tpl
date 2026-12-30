{{/*
Names don't depend on the release: rules are cluster-wide, so there can be only one
dot-policy in a cluster, and the permissions name the objects.

app.kubernetes.io/instance is left out on purpose. Argo CD may set it to track objects,
and that is how the manager recognizes Argo CD (own in internal/webhook/reconciler.go).
*/}}
{{- define "dot-policy.labels" -}}
app.kubernetes.io/name: dot-policy
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end }}

{{- define "dot-policy.selector" -}}
control-plane: controller-manager
app.kubernetes.io/name: dot-policy
{{- end }}

{{/* The published digest belongs to the published tag, so another tag drops it. */}}
{{- define "dot-policy.image" -}}
{{- $digest := .Values.image.digest -}}
{{- if and (not $digest) (not .Values.image.tag) -}}
{{- $digest = index (.Chart.Annotations | default dict) "policy.devopstoolkit.ai/image-digest" -}}
{{- end -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{ with $digest }}@{{ . }}{{ end }}
{{- end }}

{{/* 90% of the memory limit, so that Go frees memory earlier instead of being killed. */}}
{{- define "dot-policy.goMemoryLimit" -}}
{{- with ((.Values.resources).limits).memory -}}
{{- $mebibytes := regexFind "^[0-9]+" . | int64 -}}
{{- if hasSuffix "Gi" . }}{{ $mebibytes = mul $mebibytes 1024 }}{{ end -}}
{{ div (mul $mebibytes 9) 10 }}MiB
{{- end -}}
{{- end }}

{{/* Settings that aren't set are left to the manager. */}}
{{- define "dot-policy.args" -}}
{{- $v := .Values -}}
{{- $args := list "--metrics-bind-address=:8443" "--leader-elect" "--health-probe-bind-address=:8081"
  "--webhook-configuration=dot-policy-webhook" "--webhook-service=dot-policy-webhook"
  "--webhook-secret=dot-policy-webhook-certificate" -}}
{{- if $v.certManager.enabled -}}
{{- $args = append $args "--webhook-cert-path=/etc/dot-policy/webhook-certificate" -}}
{{- end -}}
{{- range list
  (list "threshold" $v.judges.threshold)
  (list "without-llm" $v.judges.withoutLLM)
  (list "allow-http" $v.judges.allowHTTP)
  (list "jev-url" $v.judges.decisionModel.url)
  (list "jev-model" $v.judges.decisionModel.model)
  (list "jev-timeout" $v.judges.decisionModel.timeout)
  (list "llm-url" $v.judges.llm.url)
  (list "llm-model" $v.judges.llm.model)
  (list "llm-timeout" $v.judges.llm.timeout)
  (list "llm-effort" $v.judges.llm.reasoningEffort)
  (list "audit-interval" $v.audit.interval)
  (list "audit-max-judgments-per-day" $v.audit.maxJudgmentsPerDay)
  (list "audit-max-judgments" $v.audit.maxJudgments)
  (list "audit-rate" $v.audit.rate)
  (list "audit-concurrency" $v.audit.concurrency)
  (list "admission-concurrency-per-user" $v.admission.perUser.concurrency)
  (list "admission-burst-per-user" $v.admission.perUser.burst)
  (list "admission-rate-per-user" $v.admission.perUser.rate)
  (list "admission-concurrency-per-service-accounts" $v.admission.perServiceAccounts.concurrency)
  (list "admission-burst-per-service-accounts" $v.admission.perServiceAccounts.burst)
  (list "admission-rate-per-service-accounts" $v.admission.perServiceAccounts.rate)
  (list "excluded-namespaces" (join "," $v.excludedNamespaces))
  (list "redact-paths" (join "," $v.redactPaths))
-}}
{{- $value := last . -}}
{{- if not (or (kindIs "invalid" $value) (eq (toString $value) "")) -}}
{{- /* Numbers in values files are floats, and 1000000 would become 1e+06. */ -}}
{{- if and (kindIs "float64" $value) (eq (floor $value) $value) }}{{ $value = int64 $value }}{{ end -}}
{{- $args = append $args (printf "--%s=%v" (first .) $value) -}}
{{- end -}}
{{- end -}}
{{- toYaml (concat $args $v.extraArgs) -}}
{{- end }}

{{/*
Whether a CRD may be installed: it is missing, or this release installed it. Without
access to the cluster nobody can tell, and the user's setting decides.
*/}}
{{- define "dot-policy.mayInstallCRD" -}}
{{- $found := lookup "apiextensions.k8s.io/v1" "CustomResourceDefinition" "" .name -}}
{{- $owner := ($found.metadata).annotations | default dict -}}
{{- if or (not $found) (and
  (eq (index $owner "meta.helm.sh/release-name" | default "") .root.Release.Name)
  (eq (index $owner "meta.helm.sh/release-namespace" | default "") .root.Release.Namespace)) -}}
true
{{- end -}}
{{- end }}
