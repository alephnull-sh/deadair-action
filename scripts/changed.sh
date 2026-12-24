#!/usr/bin/env bash
set -euo pipefail

runner_tmp=${RUNNER_TEMP:?RUNNER_TEMP is not set}
github_output=${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}
github_summary=${GITHUB_STEP_SUMMARY:-}

if command -v cygpath >/dev/null 2>&1; then
	runner_tmp=$(cygpath -m "$runner_tmp")
fi

fail_on=${DEADAIR_ACTION_FAIL_ON:-findings}
changed_only=${DEADAIR_ACTION_CHANGED_ONLY:-false}
candidate_input=${DEADAIR_ACTION_CANDIDATE_RULE:-}
exclude_input=${DEADAIR_ACTION_EXCLUDE_PATHS:-}

escape_md() {
	local s="$1"
	s="${s//\\/\\\\}"
	s="${s//\`/\\\`}"
	s="${s//\*/\\*}"
	s="${s//_/\\_}"
	s="${s//\[/\\[}"
	s="${s//\]/\\]}"
	s="${s//</\\<}"
	s="${s//>/\\>}"
	s="${s//|/\\|}"
	printf '%s' "$s"
}

write_incomplete() {
	local reason="$1"
	printf 'deadair-action: %s\n' "$reason" >&2
	if [[ -n $github_summary ]]; then
		{
			printf '### ! deadair · Detection coverage\n\n'
			printf '**Incomplete** · %s\n\n' "$(escape_md "$reason")"
		} >>"$github_summary"
	fi
	{
		printf 'skip=false\n'
		printf 'failed=true\n'
		printf 'rules-file=\n'
	} >>"$github_output"
	exit 0
}

write_skipped() {
	local reason="$1"
	if [[ -n $github_summary ]]; then
		{
			printf '### ○ deadair · Detection coverage\n\n'
			printf '**Skipped** · %s\n\n' "$(escape_md "$reason")"
		} >>"$github_summary"
	fi
	{
		printf 'skip=true\n'
		printf 'failed=false\n'
		printf 'rules-file=\n'
	} >>"$github_output"
	exit 0
}

case "$fail_on" in
findings | never) ;;
regression)
	write_incomplete 'fail-on: regression requires baseline comparison (planned for deadair-action v1.1.0); use findings or never.'
	;;
*)
	write_incomplete 'unsupported fail-on value (use findings or never).'
	;;
esac

case "$changed_only" in
true | false) ;;
*)
	write_incomplete 'changed-only must be true or false.'
	;;
esac

case "${DEADAIR_ACTION_DISCLOSE_CANDIDATE_PATHS:-}" in
"" | true | false) ;;
*)
	write_incomplete 'disclose-candidate-paths must be true, false, or empty.'
	;;
esac

case "${DEADAIR_ACTION_ANNOTATIONS:-true}" in
true | false) ;;
*)
	write_incomplete 'annotations must be true or false.'
	;;
esac

case "${DEADAIR_ACTION_VERIFY_ATTESTATION:-false}" in
true | false) ;;
*)
	write_incomplete 'verify-attestation must be true or false.'
	;;
esac

case "${DEADAIR_ACTION_UPLOAD_ARTIFACT:-true}" in
true | false) ;;
*)
	write_incomplete 'upload-artifact must be true or false.'
	;;
esac

if [[ ${GITHUB_EVENT_NAME:-} == pull_request_target ]]; then
	printf '::warning title=deadair security notice::Running deadair on pull_request_target can expose SIEM access to untrusted pull requests. Prefer pull_request for internal branches or protect SIEM credentials with a reviewed GitHub Environment.\n'
fi

normalize_rel() {
	local p="$1"
	p="${p//\\//}"
	while [[ $p == ./* ]]; do p="${p#./}"; done
	while [[ $p == */ && $p != / ]]; do p="${p%/}"; done
	printf '%s' "$p"
}

# Collect explicit candidate paths (one per non-empty line).
declare -a configured_paths=()
if [[ -n $candidate_input ]]; then
	while IFS= read -r raw_path || [[ -n $raw_path ]]; do
		raw_path="${raw_path%$'\r'}"
		raw_path="${raw_path#"${raw_path%%[![:space:]]*}"}"
		raw_path="${raw_path%"${raw_path##*[![:space:]]}"}"
		if [[ -n $raw_path ]]; then
			configured_paths+=("$raw_path")
		fi
	done <<<"$candidate_input"
fi

# Collect optional exclude-paths glob patterns (one per non-empty line).
declare -a exclude_patterns=()
if [[ -n $exclude_input ]]; then
	while IFS= read -r raw_pat || [[ -n $raw_pat ]]; do
		raw_pat="${raw_pat%$'\r'}"
		raw_pat="${raw_pat#"${raw_pat%%[![:space:]]*}"}"
		raw_pat="${raw_pat%"${raw_pat##*[![:space:]]}"}"
		if [[ -n $raw_pat ]]; then
			exclude_patterns+=("$(normalize_rel "$raw_pat")")
		fi
	done <<<"$exclude_input"
fi

matches_excluded() {
	local rel="$1"
	if [[ ${#exclude_patterns[@]} -eq 0 ]]; then
		return 1
	fi
	local pat tail prefix left right
	for pat in "${exclude_patterns[@]}"; do
		# shellcheck disable=SC2053
		if [[ $rel == $pat ]]; then
			return 0
		fi
		if [[ $pat == "**/"* ]]; then
			tail="${pat#\*\*/}"
			# shellcheck disable=SC2053
			if [[ $rel == $tail || $rel == */$tail ]]; then
				return 0
			fi
		fi
		if [[ $pat == *"/**" ]]; then
			prefix="${pat%/\*\*}"
			if [[ $rel == "$prefix" || $rel == "$prefix/"* ]]; then
				return 0
			fi
		fi
		if [[ $pat == *"/**/"* ]]; then
			left="${pat%%/\*\*/*}"
			right="${pat#*/\*\*/}"
			# shellcheck disable=SC2053
			if [[ $rel == $left/$right || $rel == $left/*/$right ]]; then
				return 0
			fi
		fi
	done
	return 1
}

rules_list=$(mktemp "$runner_tmp/deadair-rules.XXXXXX")
: >"$rules_list"

is_supported_rule_file() {
	local p="$1"
	local base="${p##*/}"
	# Skip hidden files or files inside hidden directories.
	if [[ $base == .* || $p == .* || $p == */.* ]]; then
		return 1
	fi
	local lower
	lower=$(printf '%s' "$base" | tr '[:upper:]' '[:lower:]')
	case "$lower" in
	*.json | *.ndjson | *.yaml | *.yml) return 0 ;;
	*) return 1 ;;
	esac
}

is_unsupported_rule_source() {
	local p="$1"
	local base="${p##*/}"
	local lower
	lower=$(printf '%s' "$base" | tr '[:upper:]' '[:lower:]')
	case "$lower" in
	*.toml | *.bicep | *.tf | *.kql | *.eql | *.esql) return 0 ;;
	*) return 1 ;;
	esac
}

ensure_workspace_regular_path() {
	local target="$1"
	if [[ -L $target ]]; then
		write_incomplete "candidate path must not be a symlink: $target"
	fi
	if [[ ! -e $target ]]; then
		write_incomplete "candidate path does not exist: $target"
	fi
	if [[ -d $target ]]; then
		local nested_link
		nested_link=$(find "$target" -type l 2>/dev/null | head -n 1 || true)
		if [[ -n $nested_link ]]; then
			write_incomplete "candidate directory contains a symlink and is rejected: $nested_link"
		fi
	fi
}

# Non-changed-only mode: pass configured candidate paths cleanly (or empty for installed scan).
if [[ $changed_only != true ]]; then
	if [[ ${#configured_paths[@]} -gt 0 ]]; then
		selected_count=0
		for p in "${configured_paths[@]}"; do
			ensure_workspace_regular_path "$p"
			if [[ ${#exclude_patterns[@]} -eq 0 ]]; then
				printf '%s\0' "$p" >>"$rules_list"
				selected_count=$((selected_count + 1))
			elif [[ -f $p ]]; then
				rel_p=$(normalize_rel "$p")
				if ! matches_excluded "$rel_p"; then
					printf '%s\0' "$p" >>"$rules_list"
					selected_count=$((selected_count + 1))
				fi
			elif [[ -d $p ]]; then
				norm_root=$(normalize_rel "$p")
				find_out=$(mktemp "$runner_tmp/deadair-find.XXXXXX")
				if ! find "$p" -type f -print0 >"$find_out"; then
					rm -f "$find_out"
					write_incomplete "failed to enumerate candidate directory: $p"
				fi
				while IFS= read -r -d '' found_file; do
					rel_f=$(normalize_rel "$found_file")
					rel_sub="$rel_f"
					if [[ $norm_root != . && $rel_f == "$norm_root/"* ]]; then
						rel_sub="${rel_f#"$norm_root"/}"
					fi
					if is_supported_rule_file "$rel_sub" && ! matches_excluded "$rel_f"; then
						printf '%s\0' "$rel_f" >>"$rules_list"
						selected_count=$((selected_count + 1))
					fi
				done <"$find_out"
				rm -f "$find_out"
			fi
		done
		if [[ $selected_count -eq 0 ]]; then
			write_skipped 'All configured candidate rule paths were excluded by exclude-paths.'
		fi
	fi
	{
		printf 'skip=false\n'
		printf 'failed=false\n'
		printf 'rules-file=%s\n' "$rules_list"
	} >>"$github_output"
	exit 0
fi

# changed-only=true strictly requires candidate-rule and never falls through to an installed scan.
if [[ ${#configured_paths[@]} -eq 0 ]]; then
	write_incomplete 'changed-only: true requires candidate-rule to specify the rule file(s) or directory to scope.'
fi

if ! command -v git >/dev/null 2>&1 || ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	write_incomplete 'changed-only: true requires a git checkout (run actions/checkout with fetch-depth: 0 before this step).'
fi

# Read base/head commits from GITHUB_EVENT_PATH when available.
read_event_field() {
	local expr="$1"
	local event_path="${GITHUB_EVENT_PATH:-}"
	if [[ -z $event_path || ! -f $event_path ]]; then
		return 0
	fi
	if command -v node >/dev/null 2>&1; then
		node -e "const fs=require('fs');const d=JSON.parse(fs.readFileSync(process.argv[1],'utf8'));const p=process.argv[2].split('.');let v=d;for(const k of p){v=v&&v[k];}if(typeof v==='string')process.stdout.write(v);" "$event_path" "$expr" 2>/dev/null || true
	elif command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then
		python3 -c 'import json,sys; d=json.load(open(sys.argv[1],encoding="utf-8")); v=d
for k in sys.argv[2].split("."):
    v = v.get(k) if isinstance(v, dict) else None
if isinstance(v, str):
    sys.stdout.write(v)' "$event_path" "$expr" 2>/dev/null || true
	elif command -v python >/dev/null 2>&1 && python --version >/dev/null 2>&1; then
		python -c 'import json,sys; d=json.load(open(sys.argv[1],encoding="utf-8")); v=d
for k in sys.argv[2].split("."):
    v = v.get(k) if isinstance(v, dict) else None
if isinstance(v, str):
    sys.stdout.write(v)' "$event_path" "$expr" 2>/dev/null || true
	elif command -v jq >/dev/null 2>&1; then
		jq -r --arg p "$expr" 'getpath($p | split(".")) | select(type == "string")' "$event_path" 2>/dev/null || true
	fi
}

event_name=${GITHUB_EVENT_NAME:-}
diff_left=""
diff_right="HEAD"

case "$event_name" in
pull_request | pull_request_target)
	pr_base_sha=$(read_event_field "pull_request.base.sha")
	pr_head_sha=$(read_event_field "pull_request.head.sha")
	current_head=$(git rev-parse HEAD)
	# Distinguish GitHub's default synthetic merge checkout (refs/pull/<n>/merge,
	# where HEAD is a 2-parent merge commit with HEAD^2 == pull_request.head.sha)
	# from an explicit PR head checkout (where HEAD == pull_request.head.sha).
	if [[ -n $pr_head_sha ]] && head_p2=$(git rev-parse --verify -q HEAD^2 2>/dev/null) && head_p1=$(git rev-parse --verify -q HEAD^1 2>/dev/null) &&
		[[ $head_p2 == "$pr_head_sha" ]]; then
		diff_left="$head_p1"
		diff_right="$current_head"
	elif [[ -n $pr_base_sha ]]; then
		if ! git cat-file -e "${pr_base_sha}^{commit}" 2>/dev/null; then
			write_incomplete "pull request base commit ${pr_base_sha:0:12} is missing from git history; set fetch-depth: 0 on actions/checkout."
		fi
		if ! merge_base=$(git merge-base "$pr_base_sha" "$current_head" 2>/dev/null); then
			write_incomplete 'could not determine pull request merge-base (shallow clone); set fetch-depth: 0 on actions/checkout.'
		fi
		diff_left="$merge_base"
		diff_right="$current_head"
	else
		write_incomplete 'could not determine pull request base commit; set fetch-depth: 0 on actions/checkout.'
	fi
	;;
push)
	push_before=$(read_event_field "before")
	if [[ -z $push_before || $push_before == "0000000000000000000000000000000000000000" ]]; then
		write_incomplete 'push event has no prior base commit (new branch or tag push); run without changed-only for initial pushes.'
	fi
	if ! git cat-file -e "${push_before}^{commit}" 2>/dev/null; then
		write_incomplete "prior push commit ${push_before:0:12} is missing from git history; set fetch-depth: 0 on actions/checkout."
	fi
	diff_left="$push_before"
	diff_right="HEAD"
	;;
*)
	write_incomplete "changed-only: true is supported on pull_request and push events (current event: ${event_name:-unknown})."
	;;
esac

# Normalize configured candidate roots and verify they stay local to the repository.
declare -a norm_roots=()
for p in "${configured_paths[@]}"; do
	norm=$(normalize_rel "$p")
	if [[ -z $norm || $norm == /* || $norm == .. || $norm == ../* || $norm == */../* || $norm == */.. ]]; then
		write_incomplete "candidate-rule path must be repository-relative when changed-only is enabled: $p"
	fi
	if [[ -L $norm ]]; then
		write_incomplete "candidate-rule path must not be a symlink: $norm"
	fi
	if [[ $norm != . && ! -e $norm ]] && ! git cat-file -e "${diff_left}:${norm}" 2>/dev/null; then
		write_incomplete "candidate-rule path does not exist: $norm"
	fi
	norm_roots+=("$norm")
done

in_configured_root() {
	local rel="$1"
	local root
	for root in "${norm_roots[@]}"; do
		if [[ $rel == "$root" ]]; then
			return 0
		fi
		if [[ $root == . ]]; then
			return 0
		elif [[ -d $root && $rel == "$root/"* ]]; then
			return 0
		fi
	done
	return 1
}

matches_configured_root() {
	local rel="$1"
	local root rel_sub
	for root in "${norm_roots[@]}"; do
		if [[ $rel == "$root" ]]; then
			return 0
		fi
		if [[ $root == . ]]; then
			if is_supported_rule_file "$rel"; then
				return 0
			fi
		elif [[ -d $root && $rel == "$root/"* ]]; then
			rel_sub="${rel#"$root"/}"
			if is_supported_rule_file "$rel_sub"; then
				return 0
			fi
		fi
	done
	return 1
}

already_matched() {
	local needle="$1"
	if [[ ${#matched_files[@]} -eq 0 ]]; then
		return 1
	fi
	local item
	for item in "${matched_files[@]}"; do
		if [[ $item == "$needle" ]]; then
			return 0
		fi
	done
	return 1
}

# Materialize NUL-delimited `git diff --raw -z -M` to a temp file so any git error
# fails closed as incomplete rather than silently skipping under process substitution.
diff_file=$(mktemp "$runner_tmp/deadair-diff.XXXXXX")
if ! git -c core.quotePath=false diff --raw -z -M "$diff_left" "$diff_right" -- >"$diff_file"; then
	rm -f "$diff_file"
	write_incomplete 'git diff failed while resolving changed rule files; verify repository history and fetch-depth: 0.'
fi

declare -a matched_files=()
unsupported_changed=0

while IFS= read -r -d '' meta; do
	[[ -z $meta ]] && continue
	meta="${meta#:}"
	# Format: <oldmode> <newmode> <oldsha> <newsha> <status>
	read -r _oldmode newmode _oldsha _newsha status <<<"$meta"
	if ! IFS= read -r -d '' path1; then
		rm -f "$diff_file"
		write_incomplete 'unexpected truncated output from git diff while resolving changed rule files.'
	fi
	target_path="$path1"
	case "$status" in
	R* | C*)
		if ! IFS= read -r -d '' path2; then
			rm -f "$diff_file"
			write_incomplete 'unexpected truncated rename record from git diff while resolving changed rule files.'
		fi
		target_path="$path2"
		;;
	D*)
		# Deleted files cannot be scanned as candidates.
		continue
		;;
	A* | M* | T*) ;;
	*)
		continue
		;;
	esac

	if [[ $target_path == *$'\n'* || $target_path == *$'\r'* ]]; then
		rm -f "$diff_file"
		write_incomplete 'changed rule filename contains a newline character and cannot be assessed safely.'
	fi

	target_norm=$(normalize_rel "$target_path")
	if matches_excluded "$target_norm"; then
		continue
	fi
	if ! matches_configured_root "$target_norm"; then
		if in_configured_root "$target_norm" && is_unsupported_rule_source "$target_norm"; then
			unsupported_changed=$((unsupported_changed + 1))
		fi
		continue
	fi

	if [[ $newmode == 120000 || -L $target_norm ]]; then
		rm -f "$diff_file"
		write_incomplete "changed candidate path is a symlink and is rejected: $target_norm"
	fi
	if [[ ! -f $target_norm ]]; then
		continue
	fi
	if ! already_matched "$target_norm"; then
		matched_files+=("$target_norm")
	fi
done <"$diff_file"
rm -f "$diff_file"

if [[ ${#matched_files[@]} -eq 0 ]]; then
	if [[ $unsupported_changed -gt 0 ]]; then
		printf '::notice title=deadair skipped::Changed files under candidate-rule use extensions that deadair does not parse directly (for example .toml, .bicep, or .tf). Export or compile rules to Elastic JSON/NDJSON, Sentinel YAML/ARM, or OpenSearch JSON first.\n'
		write_skipped 'No supported rule files (.json, .ndjson, .yaml, .yml) changed; other changed files under candidate-rule require export or compilation first.'
	fi
	write_skipped 'No applicable rule files changed in this pull request or push.'
fi

for f in "${matched_files[@]}"; do
	printf '%s\0' "$f" >>"$rules_list"
done

{
	printf 'skip=false\n'
	printf 'failed=false\n'
	printf 'rules-file=%s\n' "$rules_list"
} >>"$github_output"
