# Security Policy

## Scope and Trust Model

`deadair-action` installs a pinned, SHA-256-verified release binary of [`alephnull-sh/deadair`](https://github.com/alephnull-sh/deadair), resolves changed candidate rule files when requested, executes a read-only `deadair scan`, and presents Go-rendered summaries, annotations, and structured outputs.

Key security properties:

- **Read-only SIEM posture.** `deadair` only queries index metadata, source freshness, sample field presence, and detection rule definitions. It never writes to SIEMs, never modifies rules, and never triggers alerts.
- **Pinned binary verification.** Every release of `deadair-action` commits the exact `VERSION` and 6-platform SHA-256 `checksums.txt` from an immutable `alephnull-sh/deadair` release. Both default downloads and custom `binary-base-url` / `binary-path` inputs are verified against those pinned checksums before execution. Set `verify-attestation: true` to additionally run `gh attestation verify` against the SLSA v1 provenance attestation from `alephnull-sh/deadair/.github/workflows/release.yml`.
- **Redaction enabled by default.** `redact-report` defaults to `true`. Only the exact value `false` disables redaction. Workspace-relative candidate paths (`disclose-candidate-paths`) are controlled independently so pull request checks can point reviewers to exact lines in the PR diff without disclosing live SIEM infrastructure names.
- **No dynamic script injection.** Workflow inputs are passed exclusively through environment variables, never interpolated directly into `run:` shell commands.
- **Per-step credential scoping.** Non-scan steps explicitly blank `GITHUB_TOKEN`, `GH_TOKEN` (except the optional attestation step when `verify-attestation: true`), `DEADAIR_*`, `AZURE_*`, `MSI_*`, `IDENTITY_*`, `IMDS_ENDPOINT`, and `ACTIONS_ID_TOKEN_REQUEST_*` environment variables.

## Job-Level OIDC Trust Boundary

GitHub grants OIDC (`id-token: write`) permissions and ambient runner files (such as `$HOME/.azure` created by `azure/login`) at the **job** level, not per individual step. Blanking environment variables inside `deadair-action` reduces accidental leakage between composite steps, but does not isolate `$HOME/.azure` or untrusted code running in the same job.

Follow these workflow design rules when connecting `deadair-action` to a live SIEM:

1. **Never run with SIEM credentials on `pull_request_target` for untrusted forks** unless the job is gated by a GitHub Environment with required reviewers and runs no untrusted PR code in the same job.
2. **Keep build, lint, or untrusted test steps in separate jobs** from the job that holds SIEM API keys or `id-token: write` for Azure/Sentinel OIDC.
3. **Use least-privilege read-only SIEM credentials.** See [`alephnull-sh/deadair` credential guides](https://github.com/alephnull-sh/deadair/tree/main/docs/credentials) for minimal Sentinel, Elastic, and OpenSearch permissions.
4. **Pin by full commit SHA** in production workflows (for example `alephnull-sh/deadair-action@<40-char-sha> # v1.0.0`).

## Reporting a Vulnerability

Please report security issues privately through [GitHub Security Advisories](https://github.com/alephnull-sh/deadair-action/security/advisories/new) rather than opening a public issue. Include reproduction steps, affected version or commit SHA, and any relevant workflow configuration (with credentials removed).
