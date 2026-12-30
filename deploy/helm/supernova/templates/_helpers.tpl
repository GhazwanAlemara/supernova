{{- define "supernova.fullname" -}}
{{- printf "%s-supernova" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "supernova.selector" -}}
app.kubernetes.io/name: supernova
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
