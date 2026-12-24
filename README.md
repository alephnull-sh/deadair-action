# deadair — Detection Coverage Check

Check whether your detections have the logs they need — before you merge them, and after they are running in production.

[`deadair`](https://github.com/alephnull-sh/deadair) connects read-only to **Microsoft Sentinel**, **Elastic Security**, or **OpenSearch Security Analytics** and verifies whether the tables, indices, data streams, freshness windows, and required fields behind your detection rules are actually present and usable.

| Workflow | Question answered | Trigger | What you get |
|---|---|---|---|
| **Pull request check** | Will this detection have usable data? | `pull_request` (`candidate-rule` + `changed-only: true`) | Exact `file:line` feedback in the job summary, native annotations, and optional SARIF |
| **Scheduled coverage check** | Which detections have lost their data? | `schedule` (no `candidate-rule`) | Blast-radius ranking showing which broken log source took down the most rules |

All evidence evaluation runs inside a pinned, SHA-256-verified [`deadair`](https://github.com/alephnull-sh/deadair) release binary. This Action handles verified installation, changed rule-file selection, GitHub presentation, and enforcement.

---

## Quick start

> **Production pinning:** The examples below use `@v1` for readability. In production workflows, pin this Action (and actions such as `actions/checkout` and `azure/login`) to a full 40-character commit SHA — for example `alephnull-sh/deadair-action@<commit-sha> # v1.0.0`.

### 1. Pull request check (Elastic Security)

Checks only candidate rule files added, modified, or renamed in the pull request. If a PR changes documentation or only deletes rules, the check finishes as `skipped` (`exit 0`) and never falls back to an installed SIEM scan.

```yaml
name: Detection coverage (PR)

on:
  pull_request:

permissions:
  contents: read

jobs:
  coverage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: alephnull-sh/deadair-action@v1
        with:
          backend: elastic
          elasticsearch-url: ${{ vars.ES_URL }}
          api-key: ${{ secrets.ES_API_KEY }}
          candidate-rule: detections/
          changed-only: true
          disclose-candidate-paths: true
```

### 2. Pull request check (Microsoft Sentinel with Azure OIDC)

Use a dedicated job for `id-token: write` so untrusted build or lint steps do not share the job that holds Azure OIDC credentials.

```yaml
name: Detection coverage (Sentinel PR)

on:
  pull_request:

permissions: {}

jobs:
  coverage:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: azure/login@v2
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}

      - uses: alephnull-sh/deadair-action@v1
        with:
          backend: sentinel
          azure-subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
          azure-resource-group: ${{ vars.AZURE_RESOURCE_GROUP }}
          sentinel-workspace: ${{ vars.SENTINEL_WORKSPACE }}
          candidate-rule: detections/
          changed-only: true
          disclose-candidate-paths: true
```

### 3. Scheduled coverage check (Elastic Security)

Omit `candidate-rule` to audit all enabled detections installed in the SIEM and rank outages by blast radius.

```yaml
name: Detection coverage (Scheduled)

on:
  schedule:
    - cron: "0 7 * * *"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  coverage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false

      - uses: alephnull-sh/deadair-action@v1
        with:
          backend: elastic
          elasticsearch-url: ${{ vars.ES_URL }}
          kibana-url: ${{ vars.KIBANA_URL }}
          api-key: ${{ secrets.ES_API_KEY }}
          policy-file: deadair-policy.json
```

### 4. OpenSearch Security Analytics

```yaml
      - uses: alephnull-sh/deadair-action@v1
        with:
          backend: opensearch
          opensearch-url: ${{ vars.OPENSEARCH_URL }}
          opensearch-api-key: ${{ secrets.OPENSEARCH_API_KEY }}
          candidate-rule: detections/
          changed-only: true
          disclose-candidate-paths: true
```

---

## What you see in GitHub

### Pull request job summary

With `redact-report: false` in a private repository where exposing source names is permitted:

> ### ✗ deadair · Detection coverage
>
> **Blocked** · 8 rules checked · 6 passed · 1 blocked · 1 unverified
>
> | Status | Rule | Finding | Evidence |
> |---|---|---|---|
> | BLOCKED | `detections/windows/encoded-powershell.yml:14` | No matching source | Expected `logs-windows.sysmon_operational-*` · Observed no matching index or data stream |
> | UNVERIFIED | `detections/azure/suspicious-signin.yml:9` | Unverified input | `SigninLogs` freshness could not be established; check workspace read permissions |

With default redaction (`redact-report: true`) and `disclose-candidate-paths: true`, the job summary, native annotations, and SARIF still point reviewers to `detections/windows/encoded-powershell.yml:14`, while live SIEM source, table, and index names stay replaced with HMAC pseudonyms.

### Scheduled job summary

Instead of dumping hundreds of identical rule failures, installed scans group dead detections by the underlying source or selector causing the widest loss of coverage:

> ### ✗ deadair · Detection coverage
>
> **Blocked** · 500 enabled · 235 cannot fire · 29 impaired · 271 gated findings
>
> #### Where to start
>
> | Affected | Source or selector | Evidence | Top severity |
> |---:|---|---|---|
> | 200 | `logs-windows.sysmon_operational-default` | Stale · 2h16m | critical |
> | 8 | `logs-auditd.log-default` | Empty | high |
> | 8 | `logs-o365.audit-default` | Stale · 1h14m | high |

### Accurate candidate annotations and optional SARIF

`deadair` parses candidate rule files (Elastic JSON/NDJSON, Sentinel YAML and ARM templates, OpenSearch JSON) to locate the exact selector, query, or field line behind each finding.

- When the exact line is verified, native workflow annotations and SARIF v2.1.0 (`sarif-out`) attach to that line.
- When an exact line cannot be established, `deadair` emits a file-level or job-level finding rather than guessing line 1.
- GitHub Code Scanning only displays inline diff annotations for lines changed in the PR diff; the Job Summary always displays every finding cleanly as the dependable anchor.

---

## Outcomes and enforcement

The Action separates **assessment outcome** (what `deadair` proved) from **enforcement** (whether the workflow step fails). Every run exposes its actual outcome in `steps.<id>.outputs.outcome`.

| Outcome | Meaning | `fail-on: findings` (default) | `fail-on: never` (advisory) |
|---|---|---|---|
| `passed` | Required evidence satisfied the configured policy | Pass (`0`) | Pass (`0`) |
| `blocked` | A confirmed finding violated policy | Fail (`1`) | Pass (`0`) |
| `incomplete` | Required evidence or configuration could not be established | Fail (`2`) | **Fail (`2`)** |
| `skipped` | `changed-only: true` matched zero applicable rule files | Pass (`0`) | Pass (`0`) |

Errors and `incomplete` evidence always fail the step, even under `fail-on: never`, so broken credentials, missing permissions, or shallow clones never look green.

### How `changed-only: true` works

- Requires `candidate-rule` to name the rule file(s) or directory to scope and `fetch-depth: 0` on `actions/checkout` so git history is available.
- Distinguishes GitHub's default synthetic pull-request merge checkout (`HEAD^1..HEAD`) from an explicit PR head checkout (`git merge-base <base> HEAD..HEAD`).
- Handles modified, added, copied, and renamed files (scanning the rename destination), ignores deleted files, rejects symlinks, and fails closed if a configured `candidate-rule` directory does not exist.
- Operates at the **changed rule-file** level: if a multi-rule JSON/NDJSON export file is edited, every candidate rule inside that modified file is evaluated.
- If zero matching rule files changed (for example, documentation changes or a delete-only PR), the Action exits `0` with `outcome=skipped` and never triggers an installed SIEM scan.

---

## Inputs

### Backend connection

All connection inputs fall back to standard `DEADAIR_*` environment variables when omitted. See the [`deadair` credential guides](https://github.com/alephnull-sh/deadair/tree/main/docs/credentials) for least-privilege read-only setup.

| Input | Default | Description |
|---|---|---|
| `backend` | `elastic` | Backend to scan: `elastic`, `opensearch`, or `sentinel` |
| `elasticsearch-url` | | Elasticsearch base URL (`DEADAIR_ES_URL`) |
| `kibana-url` | | Kibana base URL (`DEADAIR_KIBANA_URL`; required for installed Elastic scans, optional for candidate-only checks) |
| `kibana-space` | | Elastic Kibana space containing installed rules |
| `api-key` | | Elastic API key; also used for OpenSearch if `opensearch-api-key` is empty (`DEADAIR_API_KEY`) |
| `api-key-file` | | File containing the Elastic or OpenSearch API key |
| `opensearch-url` | | OpenSearch base URL (`DEADAIR_OPENSEARCH_URL`) |
| `opensearch-username` | | OpenSearch basic-auth username (`DEADAIR_OPENSEARCH_USERNAME`) |
| `opensearch-password` | | OpenSearch basic-auth password (`DEADAIR_OPENSEARCH_PASSWORD`) |
| `opensearch-password-file` | | File containing the OpenSearch basic-auth password |
| `opensearch-api-key` | | OpenSearch API key (`DEADAIR_OPENSEARCH_API_KEY`) |
| `azure-subscription-id` | | Azure subscription containing the Sentinel workspace (`DEADAIR_AZURE_SUBSCRIPTION_ID`) |
| `azure-resource-group` | | Azure resource group containing the Sentinel workspace (`DEADAIR_AZURE_RESOURCE_GROUP`) |
| `sentinel-workspace` | | Sentinel Log Analytics workspace name (`DEADAIR_SENTINEL_WORKSPACE`) |
| `sentinel-workspace-id` | | Optional Log Analytics workspace customer ID override |
| `sentinel-remotes-file` | | JSON file mapping literal `workspace()` targets for cross-workspace rules |
| `ca-cert` | | PEM CA bundle file for SIEM TLS verification |
| `timeout` | | Overall scan timeout (for example `90s` or `2m`) |
| `concurrency` | | Maximum parallel read-only backend queries |

### Rule selection, policy, and reporting

| Input | Default | Description |
|---|---|---|
| `candidate-rule` | | Candidate rule file or directory (newline-separated for multiple paths). Omit for installed SIEM scans |
| `changed-only` | `false` | Restrict `candidate-rule` to rule files added, copied, modified, or renamed in the PR or push |
| `policy-file` | | Path to a `deadair` policy JSON file (expected feeds, field checks, thresholds, gates) |
| `downtime-file` | | Path to a `deadair` expected-downtime JSON file |
| `max-stale` | | Source freshness window before a source counts as stale (for example `30m` or `2h`) |
| `fail-on` | `findings` | Enforcement mode: `findings` or `never` (advisory) |
| `redact-report` | `true` | Replace live infrastructure and rule names with HMAC pseudonyms; only the exact value `false` disables redaction |
| `redact-key-file` | | Secret HMAC key file (`>= 32` bytes) for stable pseudonyms across runs; implies redaction |
| `disclose-candidate-paths` | _(auto)_ | Independently control workspace-relative candidate `file:line` disclosure (`true` or `false`; defaults to `false` when redacted and `true` when unredacted) |
| `annotations` | `true` | Emit native GitHub workflow annotations (`::error` / `::warning`) |
| `sarif-out` | | Write a SARIF v2.1.0 file for GitHub Code Scanning |
| `upload-artifact` | `true` | Upload the JSON report as a workflow artifact |
| `artifact-name` | `deadair-report` | Uploaded JSON report artifact name (set uniquely per matrix job) |
| `retention-days` | `14` | Artifact retention period in days |

### Binary delivery and verification

| Input | Default | Description |
|---|---|---|
| `verify-attestation` | `false` | Also run `gh attestation verify` against the SLSA v1 provenance attestation for the pinned `deadair` binary |
| `binary-base-url` | | HTTPS mirror base URL serving `deadair_<version>_<os>-<arch>[.exe]` for restricted networks (still SHA-256 verified) |
| `binary-path` | | Pre-staged binary path on self-hosted runners (still SHA-256 verified) |

---

## Outputs

Every run populates structured outputs for downstream steps, notifications, or release gates:

| Output | Example | Description |
|---|---|---|
| `outcome` | `blocked` | Actual outcome independent of `fail-on`: `passed`, `blocked`, `incomplete`, or `skipped` |
| `exit-code` | `1` | `deadair` exit code (`0` passed/skipped, `1` blocked, `2` incomplete/error) |
| `dead-count` | `1` | Assessed detections that cannot fire |
| `impaired-count` | `0` | Assessed detections with reduced visibility |
| `gated-findings` | `1` | Active findings gating the configured policy |
| `report-path` | `/tmp/.../deadair-report.json` | Path to the JSON report on the runner (empty when skipped) |
| `sarif-path` | `deadair.sarif` | Path to the SARIF v2.1.0 report when `sarif-out` was configured |

Example downstream step reading outputs:

```yaml
      - id: coverage
        uses: alephnull-sh/deadair-action@v1
        with:
          backend: elastic
          elasticsearch-url: ${{ vars.ES_URL }}
          api-key: ${{ secrets.ES_API_KEY }}
          candidate-rule: detections/
          changed-only: true
          fail-on: never

      - name: Inspect structured outcome
        env:
          OUTCOME: ${{ steps.coverage.outputs.outcome }}
          DEAD: ${{ steps.coverage.outputs.dead-count }}
          GATED: ${{ steps.coverage.outputs.gated-findings }}
        run: echo "outcome=$OUTCOME dead=$DEAD gated=$GATED"
```

---

## Security and binary verification

- **Verified prebuilt binaries:** Each release pins `VERSION` and 6-platform SHA-256 hashes in [`checksums.txt`](checksums.txt) from an immutable [`alephnull-sh/deadair`](https://github.com/alephnull-sh/deadair/releases) release. This eliminates Go compilation overhead on CI runners; overall runtime depends on SIEM API response times and the number of checked sources.
- **Provenance verification:** Set `verify-attestation: true` to require GitHub SLSA v1 provenance attestation verification (`gh attestation verify`) in addition to the mandatory SHA-256 check.
- **Redaction by default:** `redact-report` defaults to `true`. Keep `redact-report: true` on public repositories or shared artifacts, and enable `disclose-candidate-paths: true` only when showing repository-relative rule paths is acceptable.
- **OIDC and untrusted pull requests:** GitHub grants OIDC (`id-token: write`) permissions at the job level. Never expose live SIEM credentials to untrusted fork code via `pull_request_target`, and keep untrusted build or test steps in a separate job. See [`SECURITY.md`](SECURITY.md) for full guidance.

---

## What `deadair` checks — and what it does not

`deadair` establishes **telemetry readiness under its supported checks**: whether the data sources a detection references exist, receive recent events, contain required fields, and stay within configured ingest-lag and expected-feed bounds.

It does **not** validate detection query logic, prove that a rule will match an attacker technique, confirm alert firing or downstream SOAR routing, or evaluate unsupported dynamic dependencies. Unsupported or unreadable inputs are surfaced explicitly as `unverified` or `incomplete` rather than reported as passing.

For multi-environment fleets, Prometheus metrics exporting, offline report inspection, and diffing reports locally, use the [`deadair` CLI](https://github.com/alephnull-sh/deadair).

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
