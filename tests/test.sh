#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
if command -v cygpath >/dev/null 2>&1; then
	repo_root=$(cygpath -m "$repo_root")
fi

fail() {
	printf 'FAIL: %s\n' "$1" >&2
	exit 1
}

assert_eq() {
	local got="$1"
	local want="$2"
	local label="$3"
	if [[ $got != "$want" ]]; then
		fail "$label: got '$got', want '$want'"
	fi
}

assert_contains() {
	local haystack="$1"
	local needle="$2"
	local label="$3"
	if [[ $haystack != *"$needle"* ]]; then
		fail "$label: expected substring '$needle' in:\n$haystack"
	fi
}

assert_not_contains() {
	local haystack="$1"
	local needle="$2"
	local label="$3"
	if [[ $haystack == *"$needle"* ]]; then
		fail "$label: unexpected substring '$needle' in:\n$haystack"
	fi
}

sha256_file() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print tolower($1)}'
	else
		shasum -a 256 "$1" | awk '{print tolower($1)}'
	fi
}

read_kv() {
	local file="$1"
	local key="$2"
	awk -F= -v k="$key" '$1 == k {sub(/^[^=]*=/, ""); val=$0} END {print val}' "$file"
}

find_python() {
	if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then
		printf 'python3'
	elif command -v python >/dev/null 2>&1 && python --version >/dev/null 2>&1; then
		printf 'python'
	else
		fail "python3 or python is required to run tests"
	fi
}

PYTHON_BIN=$(find_python)

tmp_root=$(mktemp -d)
if command -v cygpath >/dev/null 2>&1; then
	tmp_root=$(cygpath -m "$tmp_root")
fi
cleanup() {
	rm -rf "$tmp_root"
}
trap cleanup EXIT

# 1. Syntax check all shell scripts.
for script in "$repo_root"/scripts/*.sh "$repo_root"/tests/test.sh; do
	bash -n "$script" || fail "bash -n failed for $script"
done

# 2. Verify pinned VERSION and 6-platform checksums.txt contract.
version=$(tr -d '[:space:]' <"$repo_root/VERSION")
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "VERSION '$version' is not a clean semver tag"
for target in \
	"deadair_${version}_darwin-amd64" \
	"deadair_${version}_darwin-arm64" \
	"deadair_${version}_linux-amd64" \
	"deadair_${version}_linux-arm64" \
	"deadair_${version}_windows-amd64.exe" \
	"deadair_${version}_windows-arm64.exe"; do
	sha=$(awk -v t="$target" '$2 == t {print $1}' "$repo_root/checksums.txt")
	[[ $sha =~ ^[0-9a-f]{64}$ ]] || fail "checksums.txt missing valid SHA-256 for $target"
done

# 3. Security audit on action.yml: no ${{ in run: blocks, strict env blanking.
"$PYTHON_BIN" - "$repo_root/action.yml" <<'PY'
import re
import sys

path = sys.argv[1]
text = open(path, encoding="utf-8").read()
lines = text.splitlines()

# Check no ${{ appears inside any run: line or block.
in_run = False
run_indent = 0
for idx, line in enumerate(lines, 1):
    stripped = line.lstrip(" ")
    indent = len(line) - len(stripped)
    if in_run:
        if stripped and indent <= run_indent:
            in_run = False
        elif "${{" in line:
            raise SystemExit(f"action.yml:{idx}: expression interpolation inside run block")
    if stripped.startswith("run:"):
        if "${{" in stripped:
            raise SystemExit(f"action.yml:{idx}: expression interpolation inside run line")
        if stripped.endswith("|") or stripped.endswith(">"):
            in_run = True
            run_indent = indent

# Split steps under runs.steps and verify secret/credential blanking per step.
steps = re.split(r"(?m)^    - name: ", text)[1:]
assert len(steps) == 5, f"expected 5 composite steps, got {len(steps)}"

must_blank_non_scan = [
    "DEADAIR_BACKEND",
    "DEADAIR_ES_URL",
    "DEADAIR_KIBANA_URL",
    "DEADAIR_API_KEY",
    "DEADAIR_OPENSEARCH_URL",
    "DEADAIR_OPENSEARCH_USERNAME",
    "DEADAIR_OPENSEARCH_PASSWORD",
    "DEADAIR_OPENSEARCH_API_KEY",
    "DEADAIR_AZURE_SUBSCRIPTION_ID",
    "DEADAIR_AZURE_RESOURCE_GROUP",
    "DEADAIR_SENTINEL_WORKSPACE",
    "DEADAIR_SENTINEL_WORKSPACE_ID",
    "DEADAIR_SENTINEL_REMOTES",
    "DEADAIR_REDACT_KEY_FILE",
    "AZURE_TENANT_ID",
    "AZURE_CLIENT_ID",
    "AZURE_CLIENT_SECRET",
    "AZURE_CONFIG_DIR",
    "MSI_ENDPOINT",
    "MSI_SECRET",
    "IDENTITY_ENDPOINT",
    "IDENTITY_HEADER",
    "IMDS_ENDPOINT",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
]

for step in steps:
    name = step.splitlines()[0].strip()
    assert re.search(r'(?m)^\s+GITHUB_TOKEN: ""$', step), f"step '{name}' must blank GITHUB_TOKEN"
    if name == "Run deadair coverage check":
        for var in ("GH_TOKEN", "DEADAIR_REDACT_KEY_FILE", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
            assert re.search(rf'(?m)^\s+{var}: ""$', step), f"scan step must blank {var}"
    elif name == "Install verified deadair binary":
        for var in must_blank_non_scan:
            assert re.search(rf'(?m)^\s+{var}: ""$', step), f"step '{name}' must blank {var}"
    else:
        for var in must_blank_non_scan + ["GH_TOKEN"]:
            assert re.search(rf'(?m)^\s+{var}: ""$', step), f"step '{name}' must blank {var}"
PY

# 4. Test install.sh (matching checksum, tampered binary, symlink rejection, non-HTTPS mirror).
install_case() {
	local case_dir="$tmp_root/install"
	mkdir -p "$case_dir/action" "$case_dir/tmp"
	printf 'v1.1.0\n' >"$case_dir/action/VERSION"

	local fake_bin="$case_dir/fake-deadair"
	printf '#!/usr/bin/env bash\necho ok\n' >"$fake_bin"
	chmod +x "$fake_bin"
	local fake_sha
	fake_sha=$(sha256_file "$fake_bin")

	local os_raw arch_raw ext=""
	case "$(uname -s)" in
	Linux) os_raw="linux" ;;
	Darwin) os_raw="darwin" ;;
	MINGW* | MSYS* | CYGWIN*) os_raw="windows"; ext=".exe" ;;
	*) fail "unsupported test OS $(uname -s)" ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) arch_raw="amd64" ;;
	arm64 | aarch64) arch_raw="arm64" ;;
	*) fail "unsupported test arch $(uname -m)" ;;
	esac

	printf '%s  deadair_v1.1.0_%s-%s%s\n' "$fake_sha" "$os_raw" "$arch_raw" "$ext" >"$case_dir/action/checksums.txt"

	# 4a. Happy path with binary-path matching pinned checksum.
	local out="$case_dir/out1.txt"
	local sum="$case_dir/sum1.md"
	: >"$out"
	: >"$sum"
	GITHUB_ACTION_PATH="$case_dir/action" \
		RUNNER_TEMP="$case_dir/tmp" \
		GITHUB_OUTPUT="$out" \
		GITHUB_STEP_SUMMARY="$sum" \
		DEADAIR_ACTION_BINARY_PATH="$fake_bin" \
		bash "$repo_root/scripts/install.sh"
	local installed
	installed=$(read_kv "$out" "binary-path")
	[[ -f $installed ]] || fail "install.sh did not copy verified binary"
	assert_eq "$(sha256_file "$installed")" "$fake_sha" "installed binary sha256"

	# 4b. Tampered binary rejected with exit 2 and Incomplete summary.
	local bad_bin="$case_dir/tampered-deadair"
	printf '#!/usr/bin/env bash\necho evil\n' >"$bad_bin"
	: >"$out"
	: >"$sum"
	set +e
	GITHUB_ACTION_PATH="$case_dir/action" \
		RUNNER_TEMP="$case_dir/tmp" \
		GITHUB_OUTPUT="$out" \
		GITHUB_STEP_SUMMARY="$sum" \
		DEADAIR_ACTION_BINARY_PATH="$bad_bin" \
		bash "$repo_root/scripts/install.sh" 2>/dev/null
	local rc=$?
	set -e
	assert_eq "$rc" "2" "tampered binary exit code"
	assert_contains "$(cat "$sum")" "SHA-256 verification failed" "tampered binary summary"

	# 4c. Non-HTTPS binary-base-url rejected.
	: >"$out"
	: >"$sum"
	set +e
	GITHUB_ACTION_PATH="$case_dir/action" \
		RUNNER_TEMP="$case_dir/tmp" \
		GITHUB_OUTPUT="$out" \
		GITHUB_STEP_SUMMARY="$sum" \
		DEADAIR_ACTION_BINARY_BASE_URL="http://example.invalid/bin" \
		bash "$repo_root/scripts/install.sh" 2>/dev/null
	rc=$?
	set -e
	assert_eq "$rc" "2" "non-HTTPS binary-base-url exit code"
	assert_contains "$(cat "$sum")" "must use https://" "non-HTTPS summary"

	# 4d. Both binary-path and binary-base-url rejected.
	set +e
	GITHUB_ACTION_PATH="$case_dir/action" \
		RUNNER_TEMP="$case_dir/tmp" \
		GITHUB_OUTPUT="$out" \
		GITHUB_STEP_SUMMARY="$sum" \
		DEADAIR_ACTION_BINARY_PATH="$fake_bin" \
		DEADAIR_ACTION_BINARY_BASE_URL="https://example.invalid/bin" \
		bash "$repo_root/scripts/install.sh" 2>/dev/null
	rc=$?
	set -e
	assert_eq "$rc" "2" "mutually exclusive binary inputs exit code"

	# 4e. Symlink binary-path rejected on POSIX filesystems.
	if ln -s "$fake_bin" "$case_dir/link-bin" 2>/dev/null && [[ -L "$case_dir/link-bin" ]]; then
		set +e
		GITHUB_ACTION_PATH="$case_dir/action" \
			RUNNER_TEMP="$case_dir/tmp" \
			GITHUB_OUTPUT="$out" \
			GITHUB_STEP_SUMMARY="$sum" \
			DEADAIR_ACTION_BINARY_PATH="$case_dir/link-bin" \
			bash "$repo_root/scripts/install.sh" 2>/dev/null
		rc=$?
		set -e
		assert_eq "$rc" "2" "symlink binary-path exit code"
	fi
}
install_case

# 5. Test changed.sh git + config matrix.
changed_cases() {
	local work="$tmp_root/git-tests"
	mkdir -p "$work/repo/detections/windows" "$work/tmp"

	# Helper to run changed.sh in $work/repo and capture outputs.
	run_changed() {
		local dir="$1"
		shift
		OUT_FILE="$work/out.txt"
		SUM_FILE="$work/sum.md"
		: >"$OUT_FILE"
		: >"$SUM_FILE"
		(
			cd "$dir"
			env RUNNER_TEMP="$work/tmp" \
				GITHUB_OUTPUT="$OUT_FILE" \
				GITHUB_STEP_SUMMARY="$SUM_FILE" \
				"$@" \
				bash "$repo_root/scripts/changed.sh"
		)
	}

	# 5a. Invalid fail-on and fail-on=regression.
	run_changed "$work/repo" DEADAIR_ACTION_FAIL_ON=regression 2>/dev/null
	assert_eq "$(read_kv "$OUT_FILE" failed)" "true" "regression fail-on marks failed"
	assert_contains "$(cat "$SUM_FILE")" "v1.1.0" "regression summary mentions v1.1.0"

	run_changed "$work/repo" DEADAIR_ACTION_FAIL_ON=bogus 2>/dev/null
	assert_eq "$(read_kv "$OUT_FILE" failed)" "true" "bogus fail-on marks failed"

	run_changed "$work/repo" DEADAIR_ACTION_DISCLOSE_CANDIDATE_PATHS=maybe 2>/dev/null
	assert_eq "$(read_kv "$OUT_FILE" failed)" "true" "invalid disclose-candidate-paths marks failed"

	run_changed "$work/repo" DEADAIR_ACTION_ANNOTATIONS=maybe 2>/dev/null
	assert_eq "$(read_kv "$OUT_FILE" failed)" "true" "invalid annotations marks failed"

	# 5b. changed-only=true without candidate-rule fails closed (never falls through to installed scan).
	run_changed "$work/repo" DEADAIR_ACTION_CHANGED_ONLY=true 2>/dev/null
	assert_eq "$(read_kv "$OUT_FILE" failed)" "true" "changed-only without candidate-rule fails"
	assert_eq "$(read_kv "$OUT_FILE" skip)" "false" "changed-only without candidate-rule does not skip"

	# 5c. Non-changed-only with empty candidate-rule succeeds cleanly for installed scans.
	run_changed "$work/repo" DEADAIR_ACTION_CHANGED_ONLY=false
	assert_eq "$(read_kv "$OUT_FILE" failed)" "false" "installed mode failed=false"
	assert_eq "$(read_kv "$OUT_FILE" skip)" "false" "installed mode skip=false"
	local rf
	rf=$(read_kv "$OUT_FILE" rules-file)
	[[ -f $rf && ! -s $rf ]] || fail "installed mode should emit empty rules-file"

	# Initialize git repository for PR / push tests.
	(
		cd "$work/repo"
		git init -b main >/dev/null 2>&1
		git config user.name "Test User"
		git config user.email "test@example.com"
		printf '{"rule_id":"r1","name":"Keep","index":["logs-*"]}\n' >detections/windows/keep.json
		printf '{"rule_id":"r2","name":"Delete me","index":["logs-*"]}\n' >detections/windows/delete-me.json
		printf '{"rule_id":"r3","name":"Rename me","index":["logs-*"]}\n' >detections/windows/old-name.json
		printf '# docs\n' >README.md
		git add .
		git commit -m "initial" >/dev/null
	)
	local base_sha
	base_sha=$(git -C "$work/repo" rev-parse HEAD)

	# Create feature branch: modify keep.json, rename old-name.json -> new-name.json, delete delete-me.json, edit README.md.
	(
		cd "$work/repo"
		git checkout -b feat/rules >/dev/null 2>&1
		printf '{"rule_id":"r1","name":"Keep updated","index":["missing-*"]}\n' >detections/windows/keep.json
		git mv detections/windows/old-name.json detections/windows/new-name.json
		git rm -q detections/windows/delete-me.json
		printf 'updated docs\n' >>README.md
		git add detections/windows/keep.json README.md
		git commit -m "rule changes" >/dev/null
	)
	local head_sha
	head_sha=$(git -C "$work/repo" rev-parse HEAD)

	# 5d. Direct PR head checkout (HEAD == pr.head.sha, uses merge-base).
	local event_pr="$work/event-pr.json"
	printf '{"pull_request":{"base":{"sha":"%s"},"head":{"sha":"%s"}}}\n' "$base_sha" "$head_sha" >"$event_pr"
	run_changed "$work/repo" \
		GITHUB_EVENT_NAME=pull_request \
		GITHUB_EVENT_PATH="$event_pr" \
		DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
		DEADAIR_ACTION_CHANGED_ONLY=true
	assert_eq "$(read_kv "$OUT_FILE" failed)" "false" "direct PR checkout failed=false"
	assert_eq "$(read_kv "$OUT_FILE" skip)" "false" "direct PR checkout skip=false"
	rf=$(read_kv "$OUT_FILE" rules-file)
	local selected
	selected=$(tr '\0' '\n' <"$rf" | LC_ALL=C sort)
	assert_eq "$selected" "$(printf 'detections/windows/keep.json\ndetections/windows/new-name.json')" "direct PR selected rules (modify + rename dest, skip delete + README)"

	# 5e. Synthetic GitHub PR merge commit checkout (HEAD^1 == base, HEAD^2 == pr.head.sha).
	(
		cd "$work/repo"
		git checkout main >/dev/null 2>&1
		printf 'main advance\n' >CHANGELOG.md
		git add CHANGELOG.md
		git commit -m "advance main" >/dev/null
		git checkout -b synthetic-merge >/dev/null 2>&1
		git merge --no-ff -m "Merge PR" feat/rules >/dev/null 2>&1
	)
	run_changed "$work/repo" \
		GITHUB_EVENT_NAME=pull_request \
		GITHUB_EVENT_PATH="$event_pr" \
		DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
		DEADAIR_ACTION_CHANGED_ONLY=true
	assert_eq "$(read_kv "$OUT_FILE" failed)" "false" "synthetic merge checkout failed=false"
	assert_eq "$(read_kv "$OUT_FILE" skip)" "false" "synthetic merge checkout skip=false"
	rf=$(read_kv "$OUT_FILE" rules-file)
	selected=$(tr '\0' '\n' <"$rf" | LC_ALL=C sort)
	assert_eq "$selected" "$(printf 'detections/windows/keep.json\ndetections/windows/new-name.json')" "synthetic merge selected rules"

	# 5f. Nonexistent candidate-rule directory fails closed instead of silently skipping.
	run_changed "$work/repo" \
		GITHUB_EVENT_NAME=pull_request \
		GITHUB_EVENT_PATH="$event_pr" \
		DEADAIR_ACTION_CANDIDATE_RULE="detectionz/" \
		DEADAIR_ACTION_CHANGED_ONLY=true 2>/dev/null
	assert_eq "$(read_kv "$OUT_FILE" failed)" "true" "typo directory fails closed"
	assert_contains "$(cat "$SUM_FILE")" "does not exist" "typo directory summary"

	# 5g. Deleted-only rule PR produces clean skipped outcome (never installed scan).
	(
		cd "$work/repo"
		git checkout main >/dev/null 2>&1
		git checkout -b feat/delete-only >/dev/null 2>&1
		git rm -q detections/windows/delete-me.json
		git commit -m "remove rule" >/dev/null
	)
	local del_base del_head
	del_base=$(git -C "$work/repo" rev-parse main)
	del_head=$(git -C "$work/repo" rev-parse HEAD)
	printf '{"pull_request":{"base":{"sha":"%s"},"head":{"sha":"%s"}}}\n' "$del_base" "$del_head" >"$event_pr"
	run_changed "$work/repo" \
		GITHUB_EVENT_NAME=pull_request \
		GITHUB_EVENT_PATH="$event_pr" \
		DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
		DEADAIR_ACTION_CHANGED_ONLY=true
	assert_eq "$(read_kv "$OUT_FILE" skip)" "true" "delete-only PR skips cleanly"
	assert_eq "$(read_kv "$OUT_FILE" failed)" "false" "delete-only PR failed=false"
	assert_contains "$(cat "$SUM_FILE")" "Skipped" "delete-only PR summary"

	# 5h. Docs-only PR skips cleanly.
	(
		cd "$work/repo"
		git checkout main >/dev/null 2>&1
		git checkout -b feat/docs-only >/dev/null 2>&1
		printf 'doc tweak\n' >>README.md
		git add README.md
		git commit -m "docs" >/dev/null
	)
	local docs_head
	docs_head=$(git -C "$work/repo" rev-parse HEAD)
	printf '{"pull_request":{"base":{"sha":"%s"},"head":{"sha":"%s"}}}\n' "$del_base" "$docs_head" >"$event_pr"
	run_changed "$work/repo" \
		GITHUB_EVENT_NAME=pull_request \
		GITHUB_EVENT_PATH="$event_pr" \
		DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
		DEADAIR_ACTION_CHANGED_ONLY=true
	assert_eq "$(read_kv "$OUT_FILE" skip)" "true" "docs-only PR skips cleanly"

	# 5i. Shallow clone missing base commit fails closed with fetch-depth: 0 hint.
	local shallow_dir="$work/shallow"
	git clone --depth 1 --no-local "$work/repo" "$shallow_dir" >/dev/null 2>&1
	printf '{"pull_request":{"base":{"sha":"%s"},"head":{"sha":"%s"}}}\n' "$base_sha" "$(git -C "$shallow_dir" rev-parse HEAD)" >"$event_pr"
	run_changed "$shallow_dir" \
		GITHUB_EVENT_NAME=pull_request \
		GITHUB_EVENT_PATH="$event_pr" \
		DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
		DEADAIR_ACTION_CHANGED_ONLY=true 2>/dev/null
	assert_eq "$(read_kv "$OUT_FILE" failed)" "true" "shallow clone fails closed"
	assert_contains "$(cat "$SUM_FILE")" "fetch-depth: 0" "shallow clone hint"

	# 5j. Push event selects changed file; all-zero before SHA fails closed.
	local event_push="$work/event-push.json"
	(
		cd "$work/repo"
		git checkout feat/rules >/dev/null 2>&1
	)
	printf '{"before":"%s"}\n' "$base_sha" >"$event_push"
	run_changed "$work/repo" \
		GITHUB_EVENT_NAME=push \
		GITHUB_EVENT_PATH="$event_push" \
		DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
		DEADAIR_ACTION_CHANGED_ONLY=true
	assert_eq "$(read_kv "$OUT_FILE" failed)" "false" "push event failed=false"
	assert_eq "$(read_kv "$OUT_FILE" skip)" "false" "push event skip=false"

	printf '{"before":"0000000000000000000000000000000000000000"}\n' >"$event_push"
	run_changed "$work/repo" \
		GITHUB_EVENT_NAME=push \
		GITHUB_EVENT_PATH="$event_push" \
		DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
		DEADAIR_ACTION_CHANGED_ONLY=true 2>/dev/null
	assert_eq "$(read_kv "$OUT_FILE" failed)" "true" "initial branch push fails closed"

	# 5k. Symlink candidate rule fails closed in changed-only mode (POSIX filesystems) and escapes summary Markdown.
	(
		cd "$work/repo"
		git checkout main >/dev/null 2>&1
		git checkout -b feat/symlink >/dev/null 2>&1
		if ln -s ../README.md "detections/windows/[link]_evil.json" 2>/dev/null && [[ -L "detections/windows/[link]_evil.json" ]]; then
			git add "detections/windows/[link]_evil.json"
			git commit -m "symlink rule" >/dev/null
		fi
	)
	if [[ -L "$work/repo/detections/windows/[link]_evil.json" ]]; then
		printf '{"pull_request":{"base":{"sha":"%s"},"head":{"sha":"%s"}}}\n' "$del_base" "$(git -C "$work/repo" rev-parse HEAD)" >"$event_pr"
		run_changed "$work/repo" \
			GITHUB_EVENT_NAME=pull_request \
			GITHUB_EVENT_PATH="$event_pr" \
			DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
			DEADAIR_ACTION_CHANGED_ONLY=true 2>/dev/null
		assert_eq "$(read_kv "$OUT_FILE" failed)" "true" "symlink rule fails closed"
		assert_contains "$(cat "$SUM_FILE")" "symlink" "symlink summary"
		assert_contains "$(cat "$SUM_FILE")" '\[link\]\_evil.json' "symlink path escaped in summary"

		# 5l. Nested symlink inside configured directory also fails closed when changed-only=false.
		run_changed "$work/repo" \
			DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
			DEADAIR_ACTION_CHANGED_ONLY=false 2>/dev/null
		assert_eq "$(read_kv "$OUT_FILE" failed)" "true" "nested symlink fails closed in non-changed-only mode"
	fi

	# 5m. exclude-paths filters non-rule JSON/YAML in both changed-only=true and changed-only=false.
	(
		cd "$work/repo"
		git checkout main >/dev/null 2>&1
		git checkout -b feat/excludes >/dev/null 2>&1
		mkdir -p detections/tests
		printf '{"not_a_rule":true}\n' >detections/tests/fixture.json
		printf '{"param":1}\n' >detections/windows/parameters.json
		printf '{"rule_id":"r4","name":"Real rule","index":["logs-*"]}\n' >detections/windows/real.json
		git add detections/
		git commit -m "add real rule plus fixtures" >/dev/null
	)
	local ex_head
	ex_head=$(git -C "$work/repo" rev-parse HEAD)
	printf '{"pull_request":{"base":{"sha":"%s"},"head":{"sha":"%s"}}}\n' "$del_base" "$ex_head" >"$event_pr"
	run_changed "$work/repo" \
		GITHUB_EVENT_NAME=pull_request \
		GITHUB_EVENT_PATH="$event_pr" \
		DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
		DEADAIR_ACTION_EXCLUDE_PATHS="$(printf 'detections/tests/**\n**/parameters.json')" \
		DEADAIR_ACTION_CHANGED_ONLY=true
	assert_eq "$(read_kv "$OUT_FILE" failed)" "false" "exclude-paths changed-only failed=false"
	assert_eq "$(read_kv "$OUT_FILE" skip)" "false" "exclude-paths changed-only skip=false"
	rf=$(read_kv "$OUT_FILE" rules-file)
	selected=$(tr '\0' '\n' <"$rf" | LC_ALL=C sort)
	assert_eq "$selected" "detections/windows/real.json" "exclude-paths filters fixtures and parameters.json"

	run_changed "$work/repo" \
		DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
		DEADAIR_ACTION_EXCLUDE_PATHS="$(printf 'detections/tests/**\n**/parameters.json')" \
		DEADAIR_ACTION_CHANGED_ONLY=false
	assert_eq "$(read_kv "$OUT_FILE" failed)" "false" "exclude-paths full scan failed=false"
	rf=$(read_kv "$OUT_FILE" rules-file)
	selected=$(tr '\0' '\n' <"$rf" | LC_ALL=C sort)
	assert_not_contains "$selected" "fixture.json" "non-changed-only excludes tests/**"
	assert_not_contains "$selected" "parameters.json" "non-changed-only excludes **/parameters.json"
	assert_contains "$selected" "detections/windows/real.json" "non-changed-only retains real rule"

	# 5n. Unsupported rule format (.toml) produces helpful skip notice instead of silent skip.
	(
		cd "$work/repo"
		git checkout main >/dev/null 2>&1
		git checkout -b feat/toml-only >/dev/null 2>&1
		printf '[rule]\nname = "Elastic TOML"\n' >detections/windows/rule.toml
		git add detections/windows/rule.toml
		git commit -m "add toml rule" >/dev/null
	)
	local toml_head toml_stdout
	toml_head=$(git -C "$work/repo" rev-parse HEAD)
	printf '{"pull_request":{"base":{"sha":"%s"},"head":{"sha":"%s"}}}\n' "$del_base" "$toml_head" >"$event_pr"
	toml_stdout=$(run_changed "$work/repo" \
		GITHUB_EVENT_NAME=pull_request \
		GITHUB_EVENT_PATH="$event_pr" \
		DEADAIR_ACTION_CANDIDATE_RULE="detections/" \
		DEADAIR_ACTION_CHANGED_ONLY=true)
	assert_eq "$(read_kv "$OUT_FILE" skip)" "true" "toml-only PR skips"
	assert_contains "$toml_stdout" "::notice title=deadair skipped::" "toml-only PR emits export notice"
	assert_contains "$(cat "$SUM_FILE")" "export or compilation" "toml-only summary mentions export"
}
changed_cases

# 6. Test gate.sh outcome × enforcement matrix.
run_gate() {
	set +e
	env "$@" bash "$repo_root/scripts/gate.sh" 2>/dev/null
	GATE_RC=$?
	set -e
}

run_gate DEADAIR_ACTION_SKIP=true DEADAIR_ACTION_SELECTION_FAILED=false
assert_eq "$GATE_RC" "0" "gate skipped"

run_gate DEADAIR_ACTION_SKIP=false DEADAIR_ACTION_SELECTION_FAILED=true DEADAIR_ACTION_FAIL_ON=never
assert_eq "$GATE_RC" "2" "gate selection failed ignores fail-on=never"

run_gate DEADAIR_ACTION_SKIP=false DEADAIR_ACTION_SELECTION_FAILED=false DEADAIR_ACTION_INSTALL_OUTCOME=failure DEADAIR_ACTION_FAIL_ON=never
assert_eq "$GATE_RC" "2" "gate install failure exits 2"

run_gate DEADAIR_ACTION_REPORT_CREATED=false DEADAIR_ACTION_OUTCOME=passed DEADAIR_ACTION_EXIT_CODE=0
assert_eq "$GATE_RC" "2" "gate missing report fails closed"

run_gate DEADAIR_ACTION_REPORT_CREATED=true DEADAIR_ACTION_OUTCOME=passed DEADAIR_ACTION_EXIT_CODE=0 DEADAIR_ACTION_FAIL_ON=findings
assert_eq "$GATE_RC" "0" "gate passed"

run_gate DEADAIR_ACTION_REPORT_CREATED=true DEADAIR_ACTION_OUTCOME=passed DEADAIR_ACTION_EXIT_CODE=1 DEADAIR_ACTION_FAIL_ON=never
assert_eq "$GATE_RC" "2" "gate passed with nonzero exit fails closed"

run_gate DEADAIR_ACTION_REPORT_CREATED=true DEADAIR_ACTION_OUTCOME=blocked DEADAIR_ACTION_EXIT_CODE=1 DEADAIR_ACTION_FAIL_ON=findings
assert_eq "$GATE_RC" "1" "gate blocked fails under findings"

run_gate DEADAIR_ACTION_REPORT_CREATED=true DEADAIR_ACTION_OUTCOME=blocked DEADAIR_ACTION_EXIT_CODE=1 DEADAIR_ACTION_FAIL_ON=never
assert_eq "$GATE_RC" "0" "gate blocked passes under advisory never"

run_gate DEADAIR_ACTION_REPORT_CREATED=true DEADAIR_ACTION_OUTCOME=blocked DEADAIR_ACTION_EXIT_CODE=2 DEADAIR_ACTION_FAIL_ON=never
assert_eq "$GATE_RC" "2" "gate blocked with exit 2 fails closed even under never"

run_gate DEADAIR_ACTION_REPORT_CREATED=true DEADAIR_ACTION_OUTCOME=incomplete DEADAIR_ACTION_EXIT_CODE=2 DEADAIR_ACTION_FAIL_ON=never
assert_eq "$GATE_RC" "2" "gate incomplete always fails even under never"

# 7. Test scan.sh argument forwarding, redaction default, and error fallback using a stub binary.
scan_stub_cases() {
	local sc="$tmp_root/scan-stub"
	mkdir -p "$sc/tmp"
	local args_log="$sc/args.txt"
	local stub="$sc/fake-deadair"
	cat >"$stub" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" >"$STUB_ARGS_LOG"
json_out=""
summary_out=""
outputs_out=""
prev=""
for a in "$@"; do
	case "$prev" in
	--json-out) json_out="$a" ;;
	--github-summary-out) summary_out="$a" ;;
	--github-outputs) outputs_out="$a" ;;
	esac
	prev="$a"
done
if [[ ${STUB_CRASH:-false} == true ]]; then
	exit 2
fi
printf '{"ok":true}\n' >"$json_out"
printf '### ✓ deadair · Detection coverage\n\n**Passed**\n' >"$summary_out"
{
	printf 'outcome=passed\n'
	printf 'exit-code=0\n'
	printf 'dead-count=0\n'
	printf 'impaired-count=0\n'
	printf 'gated-findings=0\n'
	printf 'report-path=%s\n' "$json_out"
} >"$outputs_out"
exit 0
STUB
	chmod +x "$stub"

	# 7a. Default redaction ON, annotations ON, disclose-candidate-paths=true forwarded.
	local out="$sc/out.txt"
	local sum="$sc/sum.md"
	: >"$out"
	: >"$sum"
	STUB_ARGS_LOG="$args_log" \
		RUNNER_TEMP="$sc/tmp" \
		GITHUB_OUTPUT="$out" \
		GITHUB_STEP_SUMMARY="$sum" \
		DEADAIR_ACTION_BINARY="$stub" \
		DEADAIR_ACTION_DISCLOSE_CANDIDATE_PATHS=true \
		bash "$repo_root/scripts/scan.sh"
	local recorded
	recorded=$(cat "$args_log")
	assert_contains "$recorded" "--redact" "default redaction enabled"
	assert_contains "$recorded" "--disclose-candidate-paths=true" "disclose-candidate-paths forwarded"
	assert_contains "$recorded" "--github-annotations" "default annotations enabled"
	assert_eq "$(read_kv "$out" outcome)" "passed" "scan.sh forwards Go outcome"
	assert_eq "$(read_kv "$out" report-created)" "true" "scan.sh marks report-created=true"

	# 7b. redact-key-file forces --redact even if redact-report=false; annotations=false disables annotations.
	: >"$out"
	: >"$sum"
	STUB_ARGS_LOG="$args_log" \
		RUNNER_TEMP="$sc/tmp" \
		GITHUB_OUTPUT="$out" \
		GITHUB_STEP_SUMMARY="$sum" \
		DEADAIR_ACTION_BINARY="$stub" \
		DEADAIR_ACTION_REDACT_REPORT=false \
		DEADAIR_ACTION_REDACT_KEY_FILE="$sc/key" \
		DEADAIR_ACTION_ANNOTATIONS=false \
		bash "$repo_root/scripts/scan.sh"
	recorded=$(cat "$args_log")
	assert_contains "$recorded" "--redact" "redact-key-file forces --redact"
	assert_not_contains "$recorded" "--github-annotations" "annotations=false omits flag"

	# 7c. Non-false redact-report value (typo) still keeps --redact enabled.
	STUB_ARGS_LOG="$args_log" \
		RUNNER_TEMP="$sc/tmp" \
		GITHUB_OUTPUT="$out" \
		GITHUB_STEP_SUMMARY="$sum" \
		DEADAIR_ACTION_BINARY="$stub" \
		DEADAIR_ACTION_REDACT_REPORT=no \
		bash "$repo_root/scripts/scan.sh"
	assert_contains "$(cat "$args_log")" "--redact" "only exact false disables redaction"

	# 7d. Crash before outputs writes Incomplete summary and outcome=incomplete.
	: >"$out"
	: >"$sum"
	STUB_CRASH=true \
		STUB_ARGS_LOG="$args_log" \
		RUNNER_TEMP="$sc/tmp" \
		GITHUB_OUTPUT="$out" \
		GITHUB_STEP_SUMMARY="$sum" \
		DEADAIR_ACTION_BINARY="$stub" \
		bash "$repo_root/scripts/scan.sh"
	assert_eq "$(read_kv "$out" outcome)" "incomplete" "crash sets outcome=incomplete"
	assert_eq "$(read_kv "$out" report-created)" "false" "crash sets report-created=false"
	assert_contains "$(cat "$sum")" "**Incomplete**" "crash writes Incomplete summary"
}
scan_stub_cases

# 8. Optional real end-to-end test against mock_siem.py when DEADAIR_E2E_BINARY is provided.
if [[ -n ${DEADAIR_E2E_BINARY:-} ]]; then
	e2e_dir="$tmp_root/e2e"
	mkdir -p "$e2e_dir/work/detections/windows" "$e2e_dir/tmp"
	ready_file="$e2e_dir/siem.url"
	"$PYTHON_BIN" "$repo_root/tests/mock_siem.py" "$ready_file" &
	siem_pid=$!
	trap 'kill "$siem_pid" 2>/dev/null || true; cleanup' EXIT

	for _ in $(seq 1 50); do
		if [[ -s $ready_file ]]; then
			break
		fi
		sleep 0.1
	done
	[[ -s $ready_file ]] || fail "mock_siem.py failed to start"
	siem_url=$(tr -d '\r\n' <"$ready_file")

	# Candidate rule with missing data source on exact line 6.
	cat >"$e2e_dir/work/detections/windows/missing-sysmon.json" <<'RULE'
{
  "rule_id": "cand-missing-sysmon",
  "name": "Encoded PowerShell via Sysmon",
  "type": "query",
  "severity": "high",
  "index": [
    "logs-windows.sysmon_operational-*"
  ]
}
RULE
	# Candidate rule with live data source.
	cat >"$e2e_dir/work/detections/windows/healthy-endpoint.json" <<'RULE'
{
  "rule_id": "cand-healthy-endpoint",
  "name": "Endpoint process check",
  "type": "query",
  "severity": "medium",
  "index": [
    "logs-endpoint.events.*"
  ]
}
RULE

	# 8a. Candidate PR check: redacted + disclose-candidate-paths=true -> blocked, exact line 6 in SARIF & annotations, zero SIEM leaks.
	rules_list="$e2e_dir/rules.nul"
	printf 'detections/windows/missing-sysmon.json\0detections/windows/healthy-endpoint.json\0' >"$rules_list"
	e2e_out="$e2e_dir/out-cand.txt"
	e2e_sum="$e2e_dir/sum-cand.md"
	e2e_sarif="$e2e_dir/results.sarif"
	: >"$e2e_out"
	: >"$e2e_sum"

	e2e_stdout=$(
		cd "$e2e_dir/work"
		GITHUB_ACTIONS=true \
			RUNNER_TEMP="$e2e_dir/tmp" \
			GITHUB_OUTPUT="$e2e_out" \
			GITHUB_STEP_SUMMARY="$e2e_sum" \
			DEADAIR_ACTION_BINARY="$DEADAIR_E2E_BINARY" \
			DEADAIR_ACTION_BACKEND=elastic \
			DEADAIR_ACTION_ES_URL="$siem_url" \
			DEADAIR_ACTION_KIBANA_URL="$siem_url" \
			DEADAIR_ACTION_API_KEY=testkey \
			DEADAIR_ACTION_RULES_FILE="$rules_list" \
			DEADAIR_ACTION_REDACT_REPORT=true \
			DEADAIR_ACTION_DISCLOSE_CANDIDATE_PATHS=true \
			DEADAIR_ACTION_ANNOTATIONS=true \
			DEADAIR_ACTION_SARIF_OUT="$e2e_sarif" \
			bash "$repo_root/scripts/scan.sh"
	)
	assert_eq "$(read_kv "$e2e_out" outcome)" "blocked" "e2e candidate outcome"
	assert_eq "$(read_kv "$e2e_out" exit-code)" "1" "e2e candidate exit-code"
	assert_eq "$(read_kv "$e2e_out" dead-count)" "1" "e2e candidate dead-count"
	assert_eq "$(read_kv "$e2e_out" gated-findings)" "1" "e2e candidate gated-findings"
	assert_contains "$e2e_stdout" "::error file=detections/windows/missing-sysmon.json,line=6," "e2e exact line annotation"
	assert_not_contains "$e2e_stdout" "logs-windows.sysmon_operational" "e2e redacted annotation hides SIEM pattern"
	assert_contains "$(cat "$e2e_sum")" "detections/windows/missing-sysmon.json:6" "e2e summary discloses candidate path:line"
	assert_not_contains "$(cat "$e2e_sum")" "logs-windows.sysmon_operational" "e2e summary keeps SIEM pattern redacted"
	[[ -s $e2e_sarif ]] || fail "e2e SARIF file not created"
	assert_contains "$(cat "$e2e_sarif")" '"startLine": 6' "e2e SARIF exact line 6"

	# 8b. Installed scan: 3 rules (1 healthy, 2 dead), redacted ranked summary.
	e2e_out2="$e2e_dir/out-inst.txt"
	e2e_sum2="$e2e_dir/sum-inst.md"
	: >"$e2e_out2"
	: >"$e2e_sum2"
	(
		cd "$e2e_dir/work"
		GITHUB_ACTIONS=true \
			RUNNER_TEMP="$e2e_dir/tmp" \
			GITHUB_OUTPUT="$e2e_out2" \
			GITHUB_STEP_SUMMARY="$e2e_sum2" \
			DEADAIR_ACTION_BINARY="$DEADAIR_E2E_BINARY" \
			DEADAIR_ACTION_BACKEND=elastic \
			DEADAIR_ACTION_ES_URL="$siem_url" \
			DEADAIR_ACTION_KIBANA_URL="$siem_url" \
			DEADAIR_ACTION_API_KEY=testkey \
			DEADAIR_ACTION_REDACT_REPORT=true \
			DEADAIR_ACTION_ANNOTATIONS=false \
			bash "$repo_root/scripts/scan.sh" >/dev/null
	)
	assert_eq "$(read_kv "$e2e_out2" outcome)" "blocked" "e2e installed outcome"
	assert_eq "$(read_kv "$e2e_out2" dead-count)" "2" "e2e installed dead-count"
	assert_eq "$(read_kv "$e2e_out2" gated-findings)" "3" "e2e installed gated-findings"
	assert_contains "$(cat "$e2e_sum2")" "Where to start" "e2e installed redacted ranked summary"
	assert_not_contains "$(cat "$e2e_sum2")" "winlogbeat" "e2e installed summary keeps SIEM source redacted"

	kill "$siem_pid" 2>/dev/null || true
	wait "$siem_pid" 2>/dev/null || true
fi

printf 'ALL TESTS PASSED\n'
