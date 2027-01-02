{{- define "hop.labels" -}}
app.kubernetes.io/name: waf-hop
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end }}
{{- define "hop.name" -}}
{{- if contains "." .Release.Name }}{{ fail "Use a release name without dots" }}{{ end -}}
{{- printf "hop-%s" .Release.Name -}}
{{- end }}

{{- define "hop.siteLabels" -}}
{{- $workload := first . -}}
{{- $chart := (last .).Chart -}}
{{- merge (dict "helm.sh/chart" (printf "%s-%s" $chart.Name $chart.Version)) $workload.labels | toJson -}}
{{- end -}}

{{- define "hop.siteVolumes" -}}
{{- $site := first . -}}
{{- $role := last . -}}
{{- $volumes := (index . 1).volumes -}}
{{- $claims := 0 -}}
{{- range $volume := $volumes -}}
  {{- with $volume.persistentVolumeClaim -}}
    {{- $claims = add1 $claims -}}
    {{- if or (ne .claimName $site.claim.metadata.name) (ne (default false .readOnly) (eq $role "backup")) -}}
      {{- fail "storage owns the learning claim and only backup may mount it read-only" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if ne (int $claims) (ternary 1 0 (has $role (list "backup" "storage"))) -}}
  {{- fail "only storage and backup must mount one learning claim each" -}}
{{- end -}}
{{- toJson $volumes -}}
{{- end -}}

{{- define "tuning.client" -}}
{{ printf "%s-meter-%s" .Release.Name (printf "%s%s" (.Files.Get "tuning/settings.py") (.Files.Get "tuning/collect.py") | sha256sum | trunc 10) }}
{{- end -}}

{{- /* Every setting under limits, for the bundled proxy and for a site that opts in. */ -}}
{{- define "limits.agent" -}}
{{- $l := .Values.limits -}}
{{- dict "requestMinutes" (int $l.requestMinutes) "inspectionSeconds" (int $l.inspectionSeconds) | toJson -}}
{{- end -}}

{{- define "limits.http" -}}
{{- $l := .Values.limits -}}
{{- $u := $l.clientUploads -}}
client_max_body_size {{ int $l.bodyMegabytes }}m;
proxy_read_timeout {{ int $l.proxyTimeoutSeconds }}s;
proxy_send_timeout {{ int $l.proxyTimeoutSeconds }}s;
{{- with int $l.headerKilobytes }}
# The attachment reads headers in pieces below 64 KiB, so the total stays under it.
client_header_buffer_size {{ . }}k;
large_client_header_buffers 2 {{ div . 2 }}k;
{{- end }}
{{- if $u.enabled }}
# Requests with a body, per client address. A GET that announces one counts too.
map "$uri $request_method:$http_transfer_encoding$http_content_length" $uploads_client {
    {{- with $u.ignorePaths }}
    {{- $paths := list }}
    {{- range . }}{{ $paths = append $paths (replace "." "[.]" .) }}{{ end }}
    "~^({{ join "|" $paths }})" "";
    {{- end }}
    "~ (GET|HEAD|OPTIONS):0?$" "";
    default $binary_remote_addr;
}
limit_req_zone $uploads_client zone=uploads_rate:2m rate={{ int $u.perMinute }}r/m;
limit_conn_zone $uploads_client zone=uploads_open:2m;
{{- end }}
{{- end -}}

{{- define "limits.location" -}}
{{- $u := .Values.limits.clientUploads -}}
{{- if $u.enabled -}}
limit_req zone=uploads_rate{{ with int $u.burst }} burst={{ . }} nodelay{{ end }};
limit_conn uploads_open {{ int $u.open }};
limit_req_dry_run {{ ternary "off" "on" $u.enforce }};
limit_conn_dry_run {{ ternary "off" "on" $u.enforce }};
limit_req_status 429;
limit_conn_status 429;
limit_req_log_level warn;
limit_conn_log_level warn;
{{- else -}}
# limits.clientUploads is off.
{{- end -}}
{{- end -}}

{{- define "limits.site" -}}
{{- $data := dict "agent.json" (include "limits.agent" .) "http.conf" (printf "%s\n" (include "limits.http" .)) "location.conf" (printf "%s\n" (include "limits.location" .)) -}}
{{- dict "name" (printf "%s-limits-%s" .Release.Name ($data | toJson | sha256sum | trunc 10)) "data" $data | toJson -}}
{{- end -}}
