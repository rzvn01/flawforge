{{- define "flawforge.selector" -}}
app.kubernetes.io/name: flawforge
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "flawforge.labels" -}}
{{ include "flawforge.selector" . }}
app.kubernetes.io/version: {{ .Values.image.tag | toString | splitList "@" | first | replace "+" "_" | trunc 63 | trimSuffix "-" | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}


{{- /* Whether the pods read the reports of the Trivy Operator in their own cluster. */ -}}
{{- define "flawforge.readsCluster" -}}
{{- if eq (toString .Values.connections.readCluster) "auto" -}}
{{- range .Values.connections.list }}{{ if and (eq .kind "trivy-operator") (not .address) }}yes{{ end }}{{ end -}}
{{- else if .Values.connections.readCluster -}}
yes
{{- end -}}
{{- end -}}

{{- /* Each update spreads its own pods. Otherwise the old ones that are still there count too, and both new ones can end up
on one node. Kubernetes before 1.27 does not know the field. */ -}}
{{- define "flawforge.ownRevision" -}}
{{- if semverCompare ">=1.27-0" .Capabilities.KubeVersion.Version -}}
matchLabelKeys: [pod-template-hash]
{{- end -}}
{{- end -}}
