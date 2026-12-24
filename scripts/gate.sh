#!/usr/bin/env bash
set -euo pipefail

skip=${DEADAIR_ACTION_SKIP:-false}
selection_failed=${DEADAIR_ACTION_SELECTION_FAILED:-false}
install_outcome=${DEADAIR_ACTION_INSTALL_OUTCOME:-}
outcome=${DEADAIR_ACTION_OUTCOME:-incomplete}
status=${DEADAIR_ACTION_EXIT_CODE:-2}
created=${DEADAIR_ACTION_REPORT_CREATED:-false}
fail_on=${DEADAIR_ACTION_FAIL_ON:-findings}

if [[ $selection_failed == true ]]; then
	exit 2
fi

if [[ $skip == true ]]; then
	exit 0
fi

if [[ $install_outcome == failure ]]; then
	exit 2
fi

if [[ $created != true ]]; then
	printf 'deadair-action: scan completed without producing a JSON report (exit %s)\n' "$status" >&2
	exit 2
fi

case "$outcome" in
passed)
	if [[ $status != 0 ]]; then
		printf 'deadair-action: inconsistent outcome (%s) and exit code (%s)\n' "$outcome" "$status" >&2
		exit 2
	fi
	exit 0
	;;
blocked)
	if [[ $status != 1 ]]; then
		printf 'deadair-action: inconsistent outcome (%s) and exit code (%s)\n' "$outcome" "$status" >&2
		exit 2
	fi
	if [[ $fail_on == never ]]; then
		exit 0
	fi
	exit 1
	;;
incomplete)
	exit 2
	;;
*)
	printf 'deadair-action: unknown assessment outcome: %s\n' "$outcome" >&2
	exit 2
	;;
esac
