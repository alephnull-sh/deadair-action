# deadair — SIEM Detection Coverage Check

[![deadair CLI stars](https://img.shields.io/github/stars/alephnull-sh/deadair?style=flat&label=deadair%20CLI&color=286da8)](https://github.com/alephnull-sh/deadair)
[![CI](https://github.com/alephnull-sh/deadair-action/actions/workflows/ci.yml/badge.svg)](https://github.com/alephnull-sh/deadair-action/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/alephnull-sh/deadair-action/badge)](https://scorecard.dev/viewer/?uri=github.com/alephnull-sh/deadair-action)
[![Pinned deadair](https://img.shields.io/badge/deadair_CLI-v1.1.0-286da8)](https://github.com/alephnull-sh/deadair/releases/tag/v1.1.0)

**Check whether your Microsoft Sentinel, Elastic Security, and OpenSearch SIEM detections have the live logs and fields they need — before you merge them, and after they are running in production.**

Official GitHub Action for [`alephnull-sh/deadair`](https://github.com/alephnull-sh/deadair) — featured in [Detection Engineering Weekly](https://www.detectionengineering.net/i/208193682/detection-engineering-gem) and [tl;dr sec #341](https://tldrsec.com/p/tldr-sec-341) · [Launch write-up](https://alephnull.sh/research/detection-pr-gating/) · [CLI docs](https://alephnull-sh.github.io/deadair/) · [Sample HTML report](https://alephnull-sh.github.io/deadair/examples/sentinel/report.html)

Linters and Sigma validators check rule syntax; `deadair` connects read-only to your SIEM and verifies whether your compiled Microsoft Sentinel, Elastic Security, or OpenSearch rules actually have live, fresh telemetry and searchable fields.

| Workflow | Question answered | Trigger | What you get |
|---|---|---|---|
| **Pull request check** | Will this detection have usable data? | `pull_request` (`candidate-rule` + `changed-only: true`) | Verified `file:line` feedback in the job summary, native PR annotations, and optional SARIF |
| **Scheduled coverage check** | Which detections have lost their data? | `schedule` (no `candidate-rule`) | Blast-radius ranking showing which broken log source took down the most rules |

All evidence evaluation runs inside a pinned, SHA-256-verified [`deadair`](https://github.com/alephnull-sh/deadair) release binary (with optional SLSA v1 provenance verification). This composite Action contains zero bundled JavaScript, zero npm dependencies, and only one optional first-party transitive action (`actions/upload-artifact`).

---

## What you see in GitHub

### Pull request check (verified `file:line` feedback)

![deadair PR Job Summary and inline diff annotation on line 6](https://raw.githubusercontent.com/alephnull-sh/deadair-action/main/docs/assets/pr-check-preview.png)

### Scheduled coverage check (blast-radius ranking across 500 rules)

![deadair Scheduled Job Summary grouping 200 dead detections under one stale Sysmon stream](https://raw.githubusercontent.com/alephnull-sh/deadair-action/main/docs/assets/scheduled-summary-preview.png)

*Screenshots show unredacted output (`redact-report: false`) as used in private detection repositories. With default redaction (`redact-report: true`) and `disclose-candidate-paths: true`, candidate `file:line` locations remain visible while live SIEM table, index, and data-stream names are replaced with HMAC pseudonyms.*

---

## Supported SIEMs and rule formats

| Backend | Candidate formats parsed directly | Installed rule inventory | Credential guide |
|---|---|---|---|
| **Microsoft Sentinel** (KQL / Azure Sentinel) | Sentinel YAML (`.yaml`, `.yml`) and ARM templates (`.json`) | Scheduled & NRT analytics rules via ARM + Log Analytics | [Sentinel read-only setup](https://github.com/alephnull-sh/deadair/blob/main/docs/credentials/sentinel.md) |
| **Elastic Security** | Kibana detection rule exports (`.json`, `.ndjson`) | Installed Kibana detection rules | [Elastic read-only setup](https://github.com/alephnull-sh/deadair/blob/main/docs/credentials/elastic.md) |
| **OpenSearch Security Analytics** | OpenSearch monitor / detector JSON (`.json`) | Installed Security Analytics detectors & alerting monitors | [OpenSearch read-only setup](https://github.com/alephnull-sh/deadair/blob/main/docs/credentials/opensearch.md) |

- **Formats requiring a build step first:** Elastic `.toml` (`elastic/detection-rules`), Sentinel Bicep (`.bicep`), Terraform (`.tf`), and Sigma (`.yml`) are not parsed directly; export or compile them to Elastic JSON/NDJSON, Sentinel YAML/ARM, or OpenSearch JSON in an earlier step and pass the output directory to `candidate-rule`.
- **Cloud scope:** Sentinel currently targets Azure public cloud endpoints (`management.azure.com` and `api.loganalytics.azure.com`).

---

## Quick start

> **Production pinning:** Examples below use `@v1` for `deadair-action` so snippets stay readable. For production workflows, pin `alephnull-sh/deadair-action` to the full 40-character commit SHA printed in each [GitHub Release](https://github.com/alephnull-sh/deadair-action/releases) (for example `alephnull-sh/deadair-action@<commit-sha> # v1.0.0`).
>
> **Day-1 rollout:** The PR workflows below start in **advisory mode** (`fail-on: never`) so findings appear in Job Summaries and PR annotations without blocking merges while you validate permissions and thresholds. Remove `fail-on: never` when ready to enforce as a required check.

### 1. Microsoft Sentinel PR check (Azure OIDC)

Requires **Microsoft Sentinel Reader** and **Log Analytics Reader** on the target workspace ([setup guide](https://github.com/alephnull-sh/deadair/blob/main/docs/credentials/sentinel.md)). Match the Entra federated credential's subject to the protected `sentinel-read` GitHub Environment (branch-scoped Entra subjects fail with `AADSTS700213` on `pull_request` events; see the [PR gating write-up](https://alephnull.sh/research/detection-pr-gating/#two-snags-worth-knowing-before-your-first-run)).

```yaml
name: Detection coverage (Sentinel PR)

on:
  pull_request:

permissions: {}

jobs:
  coverage:
    runs-on: ubuntu-latest
    environment: sentinel-read
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: azure/login@dd104cccd42cbd608de2c6d3d0c5822097a29b4e # v3.1.1
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}

      - uses: alephnull-sh/deadair-action@v1
        env:
          AZURE_TOKEN_CREDENTIALS: AzureCLICredential
        with:
          backend: sentinel
          azure-subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
          azure-resource-group: ${{ vars.AZURE_RESOURCE_GROUP }}
          sentinel-workspace: ${{ vars.SENTINEL_WORKSPACE }}
          candidate-rule: detections/
          changed-only: true
          exclude-paths: |
            detections/tests/**
            **/parameters.json
          fail-on: never          # advisory first week; remove to block PRs
          redact-report: false    # private repos only; keep true on public repos
```

### 2. Elastic Security PR check

Requires a read-only Elastic API key ([setup guide](https://github.com/alephnull-sh/deadair/blob/main/docs/credentials/elastic.md)). Both `elasticsearch-url` and `kibana-url` are required for Elastic scans with `deadair v1.1.0`.

```yaml
name: Detection coverage (Elastic PR)

on:
  pull_request:

permissions: {}

jobs:
  coverage:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: alephnull-sh/deadair-action@v1
        with:
          backend: elastic
          elasticsearch-url: ${{ vars.ES_URL }}
          kibana-url: ${{ vars.KIBANA_URL }}
          api-key: ${{ secrets.ES_API_KEY }}
          candidate-rule: detections/
          changed-only: true
          exclude-paths: |
            detections/tests/**
          fail-on: never          # advisory first week; remove to block PRs
          redact-report: false    # private repos only; keep true on public repos
```

### 3. Scheduled coverage check (installed SIEM estate)

Omit `candidate-rule` to audit all enabled detections installed in the SIEM and group outages by blast radius. For private repos, set `redact-report: false` (or supply a persistent `redact-key-file`) so morning summaries and artifacts remain actionable rather than using ephemeral per-run HMAC hashes.

```yaml
name: Detection coverage (Scheduled)

on:
  schedule:
    - cron: "0 7 * * *"
  workflow_dispatch:

permissions: {}

jobs:
  coverage:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - id: coverage
        uses: alephnull-sh/deadair-action@v1
        with:
          backend: elastic
          elasticsearch-url: ${{ vars.ES_URL }}
          kibana-url: ${{ vars.KIBANA_URL }}
          api-key: ${{ secrets.ES_API_KEY }}
          max-stale: 2h
          redact-report: false    # private repos only
          fail-on: never          # or pass policy-file to accept known backlog

      - name: Route structured outputs
        if: ${{ !cancelled() }}
        env:
          OUTCOME: ${{ steps.coverage.outputs.outcome }}
          DEAD: ${{ steps.coverage.outputs.dead-count }}
          IMPAIRED: ${{ steps.coverage.outputs.impaired-count }}
          GATED: ${{ steps.coverage.outputs.gated-findings }}
        run: echo "outcome=$OUTCOME dead=$DEAD impaired=$IMPAIRED gated=$GATED"
```

### 4. OpenSearch Security Analytics

Supports basic auth (`opensearch-username` / `opensearch-password`) or API key (`opensearch-api-key`). See the [OpenSearch credential guide](https://github.com/alephnull-sh/deadair/blob/main/docs/credentials/opensearch.md).

```yaml
name: Detection coverage (OpenSearch PR)

on:
  pull_request:

permissions: {}

jobs:
  coverage:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: alephnull-sh/deadair-action@v1
        with:
          backend: opensearch
          opensearch-url: ${{ vars.OPENSEARCH_URL }}
          opensearch-username: ${{ secrets.OPENSEARCH_USERNAME }}
          opensearch-password: ${{ secrets.OPENSEARCH_PASSWORD }}
          candidate-rule: detections/
          changed-only: true
          fail-on: never
          redact-report: false    # private repos only
```

### 5. Optional SARIF + GitHub Code Scanning

Use `if: ${{ !cancelled() && steps.coverage.outputs.sarif-path != '' }}` so SARIF still uploads when `fail-on: findings` blocks a PR (`exit 1`). Note that private repositories require GitHub Code Security / GHAS for Code Scanning uploads.

```yaml
    permissions:
      contents: read
      security-events: write
    steps:
      # ... checkout and deadair-action with id: coverage, sarif-out: deadair.sarif,
      #     and disclose-candidate-paths: true ...

      - name: Upload SARIF to GitHub Code Scanning
        if: ${{ !cancelled() && steps.coverage.outputs.sarif-path != '' }}
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4
        with:
          sarif_file: ${{ steps.coverage.outputs.sarif-path }}
          category: deadair-detection-coverage
```

### 6. Private VPC / self-hosted runners (zero external downloads)

Pre-stage the verified `deadair` binary on your self-hosted runner (or mirror it on an internal HTTPS URL via `binary-base-url`). Both paths are still checked against the Action's pinned SHA-256 `checksums.txt`. Leave `verify-attestation: false` on fully air-gapped runners, as `gh attestation verify` queries GitHub's attestation API.

```yaml
  coverage:
    runs-on: [self-hosted, linux, siem-vpc]
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: alephnull-sh/deadair-action@v1
        env:
          HTTPS_PROXY: ${{ vars.CORP_PROXY }}
        with:
          backend: elastic
          elasticsearch-url: https://es.internal.corp:9200
          kibana-url: https://kibana.internal.corp:5601
          api-key: ${{ secrets.ES_API_KEY }}
          ca-cert: /etc/ssl/certs/corp-root-ca.pem
          binary-path: /opt/deadair/deadair_v1.1.0_linux-amd64
          candidate-rule: detections/
          changed-only: true
          upload-artifact: false
          redact-report: false
```

---

## First-week rollout & avoiding false positives

Three details prevent noisy week-1 surprises in real detection repositories:

1. **Default `max-stale` is `30m`.** Low-frequency audit tables (`AuditLogs`, `AzureActivity`, `AWSCloudTrail`, `o365.audit`) and staging SIEMs frequently go >30 minutes without an event. Set `max-stale` (for example `24h`) or configure per-source freshness windows in a [`policy-file`](https://github.com/alephnull-sh/deadair/blob/main/docs/usage.md#set-the-gate-policy) and maintenance windows in a `downtime-file`.
2. **Candidate rules with `enabled: false` are evaluated as enabled.** That lets you test staged rules before enabling them in production; if you intentionally merge disabled rules for log sources not onboarded yet, keep them under an excluded staging directory or use `fail-on: never` until telemetry is live.
3. **Recommended 3-step rollout:**
   - **Day 0 (local CLI):** Run `deadair check` and one baseline `deadair scan` locally to verify read-only RBAC, rule parsing, and pre-existing backlog.
   - **Week 1 (advisory PR check):** Enable `deadair-action` on `pull_request` with `changed-only: true`, `exclude-paths` for test fixtures/parameter files, and `fail-on: never`.
   - **Week 2+ (enforced PR gate):** Remove `fail-on: never` and mark the job as a required check once non-rule files and thresholds are clean. For scheduled scans with existing backlog, record accepted gaps in `policy-file` (baseline regression-only gating via `fail-on: regression` is planned for `deadair-action v1.1.0`).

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

- Requires `candidate-rule` and `fetch-depth: 0` on `actions/checkout`.
- Distinguishes GitHub's synthetic pull-request merge checkout (`HEAD^1..HEAD`) from an explicit PR head checkout (`git merge-base <base> HEAD..HEAD`).
- Handles modified, added, copied, and renamed files (scanning the rename destination), ignores deleted files, rejects symlinks, fails closed on `git diff` errors or nonexistent `candidate-rule` roots, and honors `exclude-paths`.
- Operates at the **changed rule-file** level: editing a multi-rule JSON/NDJSON export evaluates the rules inside that modified file.
- If zero supported rule files (`.json`, `.ndjson`, `.yaml`, `.yml`) changed, the Action exits `0` with `outcome=skipped` and never falls through to an installed SIEM scan. If unsupported source extensions (`.toml`, `.bicep`, `.tf`, `.kql`) changed under `candidate-rule`, it emits a clear notice rather than silently masking them.

---

## Trust & Egress Summary (for AppSec Reviews)

| Control | Posture |
|---|---|
| **Action runtime** | Pure `composite` action (~750 LOC bash + 1 pinned static Go binary); zero bundled JS, zero npm packages, zero `$GITHUB_PATH` mutations |
| **Transitive actions** | **1** optional GitHub first-party action: `actions/upload-artifact` pinned by full 40-char SHA (`upload-artifact: false` disables it) |
| **Required `permissions:`** | `contents: read` (`id-token: write` only for caller-managed Sentinel `azure/login`; `security-events: write` only if uploading SARIF). Never requires `pull-requests: write` |
| **Binary integrity** | Mandatory 6-platform SHA-256 verification against git-committed [`checksums.txt`](https://github.com/alephnull-sh/deadair-action/blob/main/checksums.txt) (even with `binary-path` / `binary-base-url`); optional `verify-attestation: true` checks SLSA v1 provenance via `gh attestation verify --hostname github.com --deny-self-hosted-runners` |
| **Credential scoping** | Non-scan steps blank `GITHUB_TOKEN`, `GH_TOKEN` (except optional attestation step), `DEADAIR_*`, `AZURE_*`, `MSI_*`, `IDENTITY_*`, `IMDS_ENDPOINT`, and `ACTIONS_ID_TOKEN_REQUEST_*`. Note: GitHub grants OIDC at the job level and `azure/login` writes to `$HOME/.azure` — see [`SECURITY.md`](https://github.com/alephnull-sh/deadair-action/blob/main/SECURITY.md) |
| **Outbound hosts** | **Binary install** (skipped if `binary-path` is set): `github.com` → `release-assets.githubusercontent.com` / `objects.githubusercontent.com` (or `binary-base-url`). **Attestation** (opt-in): `api.github.com`, `tuf-repo-cdn.sigstore.dev`. **Artifact upload** (opt-out): `*.actions.githubusercontent.com`, `*.blob.core.windows.net`. **SIEM reads:** caller's Elastic/OpenSearch URLs, or `management.azure.com` + `api.loganalytics.azure.com` + `login.microsoftonline.com` |
| **Telemetry / phone-home** | **None** |
| **Static verification** | Audited in CI with `zizmor`, `shellcheck`, cross-OS E2E (`ubuntu`, `macos`, `windows`), OpenSSF Scorecard, and GitHub Immutable Releases |

---

## Inputs

### Backend connection

All connection inputs fall back to standard `DEADAIR_*` environment variables when omitted.

| Input | Default | Description |
|---|---|---|
| `backend` | `elastic` | Backend to scan: `elastic`, `opensearch`, or `sentinel` |
| `elasticsearch-url` | | Elasticsearch base URL (`DEADAIR_ES_URL`) |
| `kibana-url` | | Kibana base URL (`DEADAIR_KIBANA_URL`; required for Elastic scans with `deadair v1.1.0`) |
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
| `exclude-paths` | | Newline-separated repo-relative globs to skip under `candidate-rule` (for example `detections/tests/**` or `**/parameters.json`) |
| `policy-file` | | Path to a `deadair` policy JSON file (expected feeds, field checks, thresholds, gates) |
| `downtime-file` | | Path to a `deadair` expected-downtime JSON file |
| `max-stale` | `30m` _(CLI default)_ | Source freshness window before a source counts as stale (for example `2h` or `24h`) |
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

| Output | Example | Description |
|---|---|---|
| `outcome` | `blocked` | Actual outcome independent of `fail-on`: `passed`, `blocked`, `incomplete`, or `skipped` |
| `exit-code` | `1` | `deadair` exit code (`0` passed/skipped, `1` blocked, `2` incomplete/error) |
| `dead-count` | `2` | Assessed detections that cannot fire |
| `impaired-count` | `0` | Assessed detections with reduced visibility |
| `gated-findings` | `2` | Active findings gating the configured policy |
| `report-path` | `/tmp/.../deadair-report.json` | Path to the JSON report on the runner (empty when skipped) |
| `sarif-path` | `deadair.sarif` | Path to the SARIF v2.1.0 report when `sarif-out` was configured |

---

## What `deadair` checks — and what it does not

`deadair` establishes **telemetry readiness under its supported checks**: whether the data sources a detection references exist, receive recent events, contain required fields, and stay within configured ingest-lag and expected-feed bounds.

It does **not** validate detection query logic, prove that a rule will match an attacker technique, confirm alert firing or downstream SOAR routing, or evaluate unsupported dynamic dependencies. Unsupported or unreadable inputs are surfaced explicitly as `unverified` or `incomplete` rather than reported as passing.

For multi-environment fleets, Prometheus metrics exporting, offline report inspection, and diffing reports locally, use the [`deadair` CLI](https://github.com/alephnull-sh/deadair).

## License

Apache License 2.0 — see [`LICENSE`](https://github.com/alephnull-sh/deadair-action/blob/main/LICENSE).
