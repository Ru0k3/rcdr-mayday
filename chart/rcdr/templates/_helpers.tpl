{{- /* Install namespace: values override, else release namespace
       (helm -n X --create-namespace). One command, no pre-made ns. */ -}}
{{- define "rcdr.ns" -}}
{{- .Values.namespace | default .Release.Namespace -}}
{{- end -}}
{{- define "rcdr.targetNamespaces" -}}
{{- if .Values.targetNamespaces -}}{{- .Values.targetNamespaces | join "," -}}{{- else -}}{{- include "rcdr.ns" . -}}{{- end -}}
{{- end -}}
{{- /* Phase99 leg C: guard covers install + target namespaces,
       deduped. Without this, forge in a target ns was unguarded. */ -}}
{{- define "rcdr.guardNamespaces" -}}
{{- $seen := dict -}}{{- $out := list -}}
{{- range $ns := concat (list (include "rcdr.ns" .)) (.Values.targetNamespaces | default list) -}}
{{- if not (hasKey $seen $ns) -}}{{- $_ := set $seen $ns true -}}{{- $out = append $out $ns -}}{{- end -}}
{{- end -}}
{{- $out | join "," -}}
{{- end -}}
{{- define "rcdr.allowNamespace" -}}
{{- .Values.agent.allowNamespace | default (include "rcdr.ns" .) -}}
{{- end -}}
{{- /* Secret name resolution: existingSecret wins, else <prefix>-<name>.
       Same helper in secrets.yaml and Pod volumes: cannot disagree. */ -}}
{{- define "rcdr.tokenSecretName" -}}
{{- if .Values.secrets.token.existingSecret -}}{{- .Values.secrets.token.existingSecret -}}{{- else -}}{{- printf "%s-token" .Values.namePrefix -}}{{- end -}}
{{- end -}}
{{- define "rcdr.warnedKeySecretName" -}}
{{- if .Values.secrets.warnedKey.existingSecret -}}{{- .Values.secrets.warnedKey.existingSecret -}}{{- else -}}{{- printf "%s-warned-key" .Values.namePrefix -}}{{- end -}}
{{- end -}}
{{- define "rcdr.agentTlsSecretName" -}}
{{- if .Values.secrets.agentTls.existingSecret -}}{{- .Values.secrets.agentTls.existingSecret -}}{{- else -}}{{- printf "%s-agent-tls" .Values.namePrefix -}}{{- end -}}
{{- end -}}
{{- define "rcdr.ctrlTlsSecretName" -}}
{{- if .Values.secrets.ctrlTls.existingSecret -}}{{- .Values.secrets.ctrlTls.existingSecret -}}{{- else -}}{{- printf "%s-ctrl-tls" .Values.namePrefix -}}{{- end -}}
{{- end -}}
{{- define "rcdr.agentCaSecretName" -}}
{{- if .Values.secrets.agentCa.existingSecret -}}{{- .Values.secrets.agentCa.existingSecret -}}{{- else -}}{{- printf "%s-agent-ca" .Values.namePrefix -}}{{- end -}}
{{- end -}}
{{- define "rcdr.clientCaSecretName" -}}
{{- if .Values.secrets.clientCa.existingSecret -}}{{- .Values.secrets.clientCa.existingSecret -}}{{- else -}}{{- printf "%s-client-ca" .Values.namePrefix -}}{{- end -}}
{{- end -}}
{{- /* CSR signerName, scoped in RBAC resourceNames + both envs. */ -}}
{{- define "rcdr.signerName" -}}
{{- printf "rcdr.io/agent-%s" .Values.namePrefix -}}
{{- end -}}
{{- /* Image ref: digest wins over tag (phase92). */ -}}
{{- define "rcdr.image" -}}
{{- if .digest -}}{{- printf "%s@%s" .repository .digest -}}{{- else -}}{{- printf "%s:%s" .repository .tag -}}{{- end -}}
{{- end -}}
{{- /* Phase93 dual-trust prev-CA Secrets (cert only, rotation window). */ -}}
{{- define "rcdr.prevAgentCaSecretName" -}}
{{- printf "%s-prev-agent-ca" .Values.namePrefix -}}
{{- end -}}
{{- define "rcdr.prevClientCaSecretName" -}}
{{- printf "%s-prev-client-ca" .Values.namePrefix -}}
{{- end -}}
