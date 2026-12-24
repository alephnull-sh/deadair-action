#!/usr/bin/env bash
set -euo pipefail

action_dir=${GITHUB_ACTION_PATH:?GITHUB_ACTION_PATH is not set}
runner_tmp=${RUNNER_TEMP:?RUNNER_TEMP is not set}
github_output=${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}
github_summary=${GITHUB_STEP_SUMMARY:-}

if command -v cygpath >/dev/null 2>&1; then
	action_dir=$(cygpath -m "$action_dir")
	runner_tmp=$(cygpath -m "$runner_tmp")
fi

fail_install() {
	local reason="$1"
	printf 'deadair-action: %s\n' "$reason" >&2
	if [[ -n $github_summary ]]; then
		{
			printf '### ! deadair · Detection coverage\n\n'
			printf '**Incomplete** · %s\n\n' "$reason"
		} >>"$github_summary"
	fi
	exit 2
}

version_file="$action_dir/VERSION"
checksums_file="$action_dir/checksums.txt"

if [[ ! -s $version_file || ! -s $checksums_file ]]; then
	fail_install 'missing pinned VERSION or checksums.txt'
fi

version=$(tr -d '[:space:]' <"$version_file")
if [[ ! $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	fail_install "invalid pinned version: $version"
fi

detect_os() {
	local raw="${RUNNER_OS:-$(uname -s)}"
	case "$raw" in
	Linux | linux) printf 'linux' ;;
	macOS | Darwin | darwin) printf 'darwin' ;;
	Windows | MINGW* | MSYS* | CYGWIN* | windows) printf 'windows' ;;
	*)
		fail_install "unsupported runner OS: $raw"
		;;
	esac
}

detect_arch() {
	local raw="${RUNNER_ARCH:-$(uname -m)}"
	case "$raw" in
	X64 | x86_64 | amd64) printf 'amd64' ;;
	ARM64 | arm64 | aarch64) printf 'arm64' ;;
	*)
		fail_install "unsupported runner architecture: $raw"
		;;
	esac
}

sha256_file() {
	local target="$1"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$target" | awk '{print tolower($1)}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$target" | awk '{print tolower($1)}'
	else
		fail_install 'neither sha256sum nor shasum is available to verify binary integrity'
	fi
}

os_name=$(detect_os)
arch_name=$(detect_arch)
ext=""
if [[ $os_name == windows ]]; then
	ext=".exe"
fi

asset="deadair_${version}_${os_name}-${arch_name}${ext}"
expected_sha=$(awk -v target="$asset" '$2 == target || $2 == ("*" target) {print tolower($1); exit}' "$checksums_file")
if [[ ! $expected_sha =~ ^[0-9a-f]{64}$ ]]; then
	fail_install "no pinned SHA-256 checksum for $asset"
fi

install_dir=$(mktemp -d "$runner_tmp/deadair-bin.XXXXXX")
chmod 0700 "$install_dir" 2>/dev/null || true
dest="$install_dir/$asset"

custom_binary_path=${DEADAIR_ACTION_BINARY_PATH:-}
custom_base_url=${DEADAIR_ACTION_BINARY_BASE_URL:-}
verify_attestation=${DEADAIR_ACTION_VERIFY_ATTESTATION:-false}

if [[ -n $custom_binary_path && -n $custom_base_url ]]; then
	fail_install 'specify either binary-path or binary-base-url, not both'
fi

if [[ -n $custom_binary_path ]]; then
	if [[ -L $custom_binary_path || ! -f $custom_binary_path ]]; then
		fail_install 'binary-path must point to a regular non-symlink file'
	fi
	cp -- "$custom_binary_path" "$dest"
else
	base_url="https://github.com/alephnull-sh/deadair/releases/download/${version}"
	if [[ -n $custom_base_url ]]; then
		if [[ ! $custom_base_url =~ ^https:// ]]; then
			fail_install 'binary-base-url must use https://'
		fi
		base_url="${custom_base_url%/}"
	fi
	url="${base_url}/${asset}"
	if ! curl -fsSLg --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --retry 3 --retry-delay 2 --max-time 120 -o "$dest" "$url"; then
		rm -f "$dest"
		fail_install "failed to download $asset (check network access or binary-base-url)"
	fi
fi

actual_sha=$(sha256_file "$dest")
if [[ $actual_sha != "$expected_sha" ]]; then
	rm -f "$dest"
	fail_install "SHA-256 verification failed for $asset (got $actual_sha, want $expected_sha)"
fi

if [[ $verify_attestation == true ]]; then
	if ! command -v gh >/dev/null 2>&1; then
		rm -f "$dest"
		fail_install 'verify-attestation is enabled, but gh CLI is not installed'
	fi
	if ! gh attestation verify "$dest" \
		--hostname github.com \
		--repo alephnull-sh/deadair \
		--signer-workflow alephnull-sh/deadair/.github/workflows/release.yml \
		--source-ref "refs/tags/${version}" \
		--predicate-type https://slsa.dev/provenance/v1 \
		--deny-self-hosted-runners; then
		rm -f "$dest"
		fail_install "SLSA provenance attestation verification failed for $asset"
	fi
fi

chmod 0700 "$dest" 2>/dev/null || chmod +x "$dest" 2>/dev/null || true

printf 'binary-path=%s\n' "$dest" >>"$github_output"
