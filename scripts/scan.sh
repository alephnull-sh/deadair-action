#!/usr/bin/env bash
set -euo pipefail

runner_tmp=${RUNNER_TEMP:?RUNNER_TEMP is not set}
github_output=${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}
github_summary=${GITHUB_STEP_SUMMARY:-}
binary=${DEADAIR_ACTION_BINARY:?DEADAIR_ACTION_BINARY is not set}

if command -v cygpath >/dev/null 2>&1; then
	runner_tmp=$(cygpath -m "$runner_tmp")
fi

# Map explicit Action inputs onto standard DEADAIR_* env vars when supplied,
# while preserving caller-provided DEADAIR_* env vars when an input is empty.
set_if_nonempty() {
	local var_name="$1"
	local value="$2"
	if [[ -n $value ]]; then
		export "$var_name=$value"
	fi
}

set_if_nonempty DEADAIR_BACKEND "${DEADAIR_ACTION_BACKEND:-}"
set_if_nonempty DEADAIR_ES_URL "${DEADAIR_ACTION_ES_URL:-}"
set_if_nonempty DEADAIR_KIBANA_URL "${DEADAIR_ACTION_KIBANA_URL:-}"
set_if_nonempty DEADAIR_API_KEY "${DEADAIR_ACTION_API_KEY:-}"
set_if_nonempty DEADAIR_OPENSEARCH_URL "${DEADAIR_ACTION_OPENSEARCH_URL:-}"
set_if_nonempty DEADAIR_OPENSEARCH_USERNAME "${DEADAIR_ACTION_OPENSEARCH_USERNAME:-}"
set_if_nonempty DEADAIR_OPENSEARCH_PASSWORD "${DEADAIR_ACTION_OPENSEARCH_PASSWORD:-}"
set_if_nonempty DEADAIR_OPENSEARCH_API_KEY "${DEADAIR_ACTION_OPENSEARCH_API_KEY:-}"
set_if_nonempty DEADAIR_AZURE_SUBSCRIPTION_ID "${DEADAIR_ACTION_AZURE_SUBSCRIPTION_ID:-}"
set_if_nonempty DEADAIR_AZURE_RESOURCE_GROUP "${DEADAIR_ACTION_AZURE_RESOURCE_GROUP:-}"
set_if_nonempty DEADAIR_SENTINEL_WORKSPACE "${DEADAIR_ACTION_SENTINEL_WORKSPACE:-}"
set_if_nonempty DEADAIR_SENTINEL_WORKSPACE_ID "${DEADAIR_ACTION_SENTINEL_WORKSPACE_ID:-}"
set_if_nonempty DEADAIR_SENTINEL_REMOTES "${DEADAIR_ACTION_SENTINEL_REMOTES_FILE:-}"

report_dir=$(mktemp -d "$runner_tmp/deadair-report.XXXXXX")
chmod 0700 "$report_dir" 2>/dev/null || true
report_path="$report_dir/deadair-report.json"
outputs_file="$report_dir/github-outputs.txt"
summary_file="$report_dir/github-summary.md"

args=(scan)

if [[ -n ${DEADAIR_ACTION_KIBANA_SPACE:-} ]]; then
	args+=(--kibana-space "$DEADAIR_ACTION_KIBANA_SPACE")
fi
if [[ -n ${DEADAIR_ACTION_API_KEY_FILE:-} ]]; then
	args+=(--api-key-file "$DEADAIR_ACTION_API_KEY_FILE")
fi
if [[ -n ${DEADAIR_ACTION_OPENSEARCH_PASSWORD_FILE:-} ]]; then
	args+=(--opensearch-password-file "$DEADAIR_ACTION_OPENSEARCH_PASSWORD_FILE")
fi
if [[ -n ${DEADAIR_ACTION_CA_CERT:-} ]]; then
	args+=(--ca-cert "$DEADAIR_ACTION_CA_CERT")
fi
if [[ -n ${DEADAIR_ACTION_TIMEOUT:-} ]]; then
	args+=(--timeout "$DEADAIR_ACTION_TIMEOUT")
fi
if [[ -n ${DEADAIR_ACTION_CONCURRENCY:-} ]]; then
	args+=(--concurrency "$DEADAIR_ACTION_CONCURRENCY")
fi
if [[ -n ${DEADAIR_ACTION_POLICY_FILE:-} ]]; then
	args+=(--policy "$DEADAIR_ACTION_POLICY_FILE")
fi
if [[ -n ${DEADAIR_ACTION_DOWNTIME_FILE:-} ]]; then
	args+=(--downtime-file "$DEADAIR_ACTION_DOWNTIME_FILE")
fi
if [[ -n ${DEADAIR_ACTION_MAX_STALE:-} ]]; then
	args+=(--max-stale "$DEADAIR_ACTION_MAX_STALE")
fi

rules_file=${DEADAIR_ACTION_RULES_FILE:-}
if [[ -n $rules_file && -s $rules_file ]]; then
	while IFS= read -r -d '' rule_path; do
		if [[ -n $rule_path ]]; then
			args+=(--rule "$rule_path")
		fi
	done <"$rules_file"
fi

if [[ -n ${DEADAIR_ACTION_SARIF_OUT:-} ]]; then
	args+=(--sarif-out "$DEADAIR_ACTION_SARIF_OUT")
fi

# Only the exact value "false" disables redaction. A key file always implies redaction.
if [[ ${DEADAIR_ACTION_REDACT_REPORT:-true} != false || -n ${DEADAIR_ACTION_REDACT_KEY_FILE:-} ]]; then
	args+=(--redact)
fi
if [[ -n ${DEADAIR_ACTION_REDACT_KEY_FILE:-} ]]; then
	args+=(--redact-key-file "$DEADAIR_ACTION_REDACT_KEY_FILE")
fi

disclose_paths=${DEADAIR_ACTION_DISCLOSE_CANDIDATE_PATHS:-}
if [[ -n $disclose_paths ]]; then
	case "$disclose_paths" in
	true | false)
		args+=(--disclose-candidate-paths="$disclose_paths")
		;;
	*)
		printf 'deadair-action: disclose-candidate-paths must be true, false, or empty\n' >&2
		exit 2
		;;
	esac
fi

if [[ ${DEADAIR_ACTION_ANNOTATIONS:-true} == true ]]; then
	args+=(--github-annotations)
fi

args+=(--github-summary-out "$summary_file")
args+=(--github-outputs "$outputs_file")
args+=(--json-out "$report_path")

set +e
"$binary" "${args[@]}"
status=$?
set -e

created=false
if [[ -s $report_path ]]; then
	created=true
fi

if [[ -n $github_summary ]]; then
	if [[ -s $summary_file ]]; then
		cat "$summary_file" >>"$github_summary"
	else
		{
			printf '### ! deadair · Detection coverage\n\n'
			printf '**Incomplete** · The scan exited with status %s before producing a report. Check the job log for connection, permission, or rule-parsing errors.\n\n' "$status"
		} >>"$github_summary"
	fi
fi

if [[ -s $outputs_file ]]; then
	cat "$outputs_file" >>"$github_output"
	printf 'report-created=%s\n' "$created" >>"$github_output"
else
	{
		printf 'outcome=incomplete\n'
		printf 'exit-code=%s\n' "$status"
		printf 'dead-count=0\n'
		printf 'impaired-count=0\n'
		printf 'gated-findings=0\n'
		printf 'report-path=\n'
		printf 'sarif-path=\n'
		printf 'report-created=%s\n' "$created"
	} >>"$github_output"
fi

# Always exit 0 here so artifact upload runs before gate.sh applies enforcement.
exit 0
