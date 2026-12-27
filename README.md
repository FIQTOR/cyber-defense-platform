# Cyber Defense Platform

Cyber Defense Platform (CDP) is an API-first orchestration and findings platform
for open-source security tools. It runs existing tools as isolated processes,
normalizes their output into one finding model, and tracks each finding over
time. It does not reimplement scanners and it never invents scan results.

Version 0.1.0 is a working backend and CLI. There is no web UI yet.

## What works in 0.1.0

- **Tool adapters:** Semgrep, Trivy, Gitleaks, TruffleHog, OWASP ZAP baseline,
  Wazuh alerts, CrowdSec `cscli`, and Falco JSON alerts.
- **Knowledge sources:** OWASP ASVS 5.0 and OWASP Cheat Sheet Series references
  by CWE, using the official ASVS data bundled in `data/`.
- **Unified engine:** asynchronous jobs, atomic claim, retries with backoff,
  timeouts, cancellation, duplicate-job prevention, worker heartbeats with
  stale-job recovery, schedules, profiles, execution logs, sanitized evidence,
  and optional SBOM artifacts.
- **Finding lifecycle:** stable fingerprints, deduplication, severity and
  confidence policy, CWE/CVE fields, status history, manual triage, automatic
  resolution for rescan-safe profiles, and reopen on reappearance.
- **Persistence:** PostgreSQL 16 with SQL migrations, plus an in-memory
  repository used only for tests.
- **Interfaces:** REST API with bearer authentication and an operator CLI.
- **Automation:** pre-commit secret gate, repository CI gates, and Dependabot.
- **Deployment:** Dockerfile and Docker Compose for the API and PostgreSQL.

## What is not included

- No web dashboard.
- No scanner binaries in the default container image. You must install reviewed,
  pinned versions or mount them into a child image. See
  [docs/INSTALLATION.md](docs/INSTALLATION.md).
- ZAP runs **baseline (passive) scans only**. It does not perform active attacks
  or a general rate-limit test.
- Wazuh and Falco adapters import alert files. They do not deploy or manage
  those products.
- CrowdSec is read through `cscli`. CDP does not block or unblock IPs.
- Schedules use fixed intervals, not cron expressions.
- No email or chat alerting. CI gates and API reports are implemented.
- No live third-party scan is claimed by the automated tests. Adapter tests use
  synthetic recorded output, and engine tests use a local fake adapter.

The full capability and license matrix is in
[docs/TOOL_MATRIX.md](docs/TOOL_MATRIX.md).

## Architecture

```text
REST client / CLI
       |
       v
  ScanService  --->  PostgreSQL (jobs, logs, findings, history, schedules)
       |                    ^
       v                    |
  Worker + Scheduler        |
       |                    |
       v                    |
  JobRunner ---> ToolAdapter ---> external tool or alert file
       |                |
       |                +--> normalized, redacted FindingDraft
       v
  Finding store + OWASP ASVS / Cheat Sheet enrichment
```

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the state machine,
finding schema, trust boundaries, and design limits.

## Quick start with Docker Compose

Docker Compose runs PostgreSQL and the API/worker. The default image does not
contain scanners.

```bash
cp .env.example .env
# Set API_AUTH_TOKEN and POSTGRES_PASSWORD in .env. Use random values.
mkdir -p workspaces
docker compose up --build -d
curl http://127.0.0.1:8080/healthz
```

The API is bound to `127.0.0.1:8080`. To scan a directory, place it under
`./workspaces` (mounted read-only at `/app/workspaces`). File and Git targets
must be inside `SCAN_ALLOWED_ROOTS`.

To use scanners in Compose, build a child image from `docker/Dockerfile` that
installs reviewed tool versions, or mount tool executables at `/usr/local/bin`.
Only install what you need. Scanner licenses differ; see
[docs/TOOL_MATRIX.md](docs/TOOL_MATRIX.md).

## Local installation

Requirements:

- Node.js 22 or newer (tested with Node 24).
- PostgreSQL 16.
- The scanner binaries you plan to use, on the worker `PATH`.

```bash
npm ci
cp .env.example .env
# Edit .env: DATABASE_URL, API_AUTH_TOKEN, SCAN_ALLOWED_ROOTS, and tool paths.
set -a
. ./.env
set +a

npm run build
npm run migrate
npm start
```

`npm start` runs the API, worker, and scheduler in one process. To run the
worker separately, use `node dist/worker.js` (or `npm run worker` for the
TypeScript source). Set `WORKER_ENABLED=false` only when a separate worker
process is running.

Check tool availability:

```bash
node dist/cli/index.js tools
```

If a binary is missing, a job fails with `TOOL_NOT_FOUND`. CDP does not fall
back to fake output.

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for per-tool requirements.

## API examples

All endpoints except `GET /healthz` require
`Authorization: Bearer $API_AUTH_TOKEN`.

```bash
export API=http://127.0.0.1:8080
export API_AUTH_TOKEN='the-token-from-your-env'

# Queue a scan. The target must be inside an allowed root.
curl -sS -X POST "$API/api/v1/scans" \
  -H "Authorization: Bearer $API_AUTH_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"profileId":"secrets-git","target":"/absolute/path/to/repo"}'

# Check job status and logs.
curl -sS "$API/api/v1/jobs/<job-id>" -H "Authorization: Bearer $API_AUTH_TOKEN"
curl -sS "$API/api/v1/jobs/<job-id>/logs" -H "Authorization: Bearer $API_AUTH_TOKEN"

# List open high findings.
curl -sS "$API/api/v1/findings?status=open&severity=high" \
  -H "Authorization: Bearer $API_AUTH_TOKEN"

# Triage a finding. A note is required for false_positive and accepted_risk.
curl -sS -X PATCH "$API/api/v1/findings/<finding-id>/status" \
  -H "Authorization: Bearer $API_AUTH_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"status":"confirmed","actor":"analyst@example.test","note":"Reproduced on staging."}'

# Summary report for a time range.
curl -sS "$API/api/v1/reports/summary?since=2026-01-01T00:00:00Z" \
  -H "Authorization: Bearer $API_AUTH_TOKEN"
```

The route list is in [docs/API.md](docs/API.md).

## Scan profiles

Profiles live in [config/profiles.json](config/profiles.json) and are loaded at
startup. The API caller selects a profile and target. Callers cannot append tool
arguments or change timeout and retry values.

| Profile | Tool | Target | Purpose |
| --- | --- | --- | --- |
| `sast` | Semgrep | directory | Static analysis with the configured ruleset |
| `secrets-git` | Gitleaks | Git repository | Secret scan of Git history |
| `secrets-staged` | Gitleaks | Git repository | Pre-commit scan of staged changes |
| `secrets-dir` | Gitleaks | directory | Secret scan of files on disk |
| `secrets-trufflehog-git` | TruffleHog | Git repository | Secret detection with verification status |
| `secrets-trufflehog-fs` | TruffleHog | directory | Filesystem secret detection |
| `dependencies` | Trivy | directory | Dependency vulnerabilities |
| `trivy-fs` | Trivy | directory | Vulnerabilities, misconfiguration, secrets |
| `container-image` | Trivy | image reference | Container image vulnerabilities |
| `sbom` | Trivy | directory | CycloneDX SBOM artifact, no findings |
| `dast-baseline` | ZAP baseline | URL | Passive web baseline scan |
| `wazuh-alerts` | Wazuh | alert file | Import `alerts.json` lines |
| `crowdsec-alerts` | CrowdSec | none | Read local alerts through `cscli` |
| `falco-events` | Falco | alert file | Import Falco JSON alert lines |

## CLI

```bash
node dist/cli/index.js migrate
node dist/cli/index.js tools
node dist/cli/index.js scan --profile secrets-git --target "$PWD" --wait --fail-on high
node dist/cli/index.js job <job-id>
```

`--wait` processes the job in the CLI process and polls until it ends. Without
`--wait`, a server worker or `node dist/worker.js` must be running. `--fail-on`
sets a non-zero exit code when an active (`open` or `confirmed`) finding at or
above that severity was observed by the job (`false_positive`, `accepted_risk`,
and `resolved` findings do not block the gate). It requires `--wait`. The gate
reads every page of findings for the job, not only the first 200. This is useful
for CI and pre-commit gates.

## Pre-commit hook and CI

Install the pre-commit hook in the platform repository, or in another repository
while pointing `CDP_ROOT` at the platform:

```bash
bash scripts/install-git-hooks.sh
# In another repository, set CDP_ROOT to this platform's absolute path first.
```

The hook runs the platform CLI with `scan --profile secrets-staged --wait
--fail-on high` against staged changes. It needs the platform environment and a reachable database. It
refuses to overwrite an existing non-CDP hook unless `--force` is used, and it
backs up the old hook when forced. Set `CDP_PRECOMMIT_SAST=1` to also run
Semgrep on the repository; this is slower. The hook is a secret gate, not a
replacement for full history scans in CI.

`.github/workflows/ci.yml` runs typecheck, tests, build, PostgreSQL integration
tests, Semgrep, and Gitleaks. `.github/dependabot.yml` monitors npm, Actions,
and Docker updates.

## Tests

```bash
npm test
# Optional PostgreSQL integration test. Use a dedicated test database.
TEST_DATABASE_URL='postgresql://user:pass@127.0.0.1:5432/cdp_test' npm run test:postgres
```

Test coverage includes:

- adapter parsing, command construction, severity mapping, and redaction using
  synthetic fixtures in `tests/fixtures/`;
- finding normalization, fingerprints, ASVS and Cheat Sheet enrichment;
- target validation and configuration validation;
- job execution, dedupe, retries, timeout, cancellation, shutdown requeue,
  heartbeat recovery, concurrency limits, schedules, finding lifecycle, and
  history using a fake local adapter;
- CLI security-gate pagination and wait-time budget helpers;
- API authentication, validation, scans, findings, triage, schedules, and
  reports;
- PostgreSQL repository lifecycle when `TEST_DATABASE_URL` is set.

The fake adapter runs a small Node.js process. These tests prove orchestration
and parsing behavior. They do not prove that a live scanner installation works
on your host. Run a real profile and inspect its job status and logs before you
depend on it.

## Security

Read [SECURITY.md](SECURITY.md) before deployment. The main rules are:

- Use a random `API_AUTH_TOKEN`. Terminate TLS at a trusted reverse proxy.
- Keep scan roots narrow. Never use `/` as a scan root.
- Never store plaintext secrets in the repository, job data, or findings.
- Treat evidence as best-effort redacted data. Regex redaction cannot catch
  every secret format. Raw tool reports are deleted after parsing.
- Review each upstream tool's license and ruleset license. TruffleHog is
  AGPL-3.0; the adapter runs it as a separate process.

Operational procedures are in
[SECURITY_OPERATIONS.md](SECURITY_OPERATIONS.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation guide](docs/INSTALLATION.md)
- [API routes](docs/API.md)
- [Integration and license matrix](docs/TOOL_MATRIX.md)
- [Implementation roadmap](docs/ROADMAP.md)
- [Security policy](SECURITY.md)
- [Security operations](SECURITY_OPERATIONS.md)
- [Third-party notices](NOTICE)

## License

Project code is licensed under Apache-2.0. See [LICENSE](LICENSE). OWASP ASVS
data and the derived CWE map are CC BY-SA 4.0. See [NOTICE](NOTICE). Upstream
tools remain under their own licenses.
