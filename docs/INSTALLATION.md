# Installation guide

## 1. Platform requirements

- Linux worker host or container. The process runner uses `shell: false`, but
  the supported deployment target is Linux.
- Node.js 22 or newer. Node 24 is used for development and CI.
- PostgreSQL 16 (other PostgreSQL-compatible versions may work; 16 is tested).
- Git for `git` targets and for the pre-commit hook.
- At least one reviewed scanner for real scans. File-ingest profiles
  (`wazuh-alerts`, `falco-events`) need no extra binary.

Disk space is needed for `ARTIFACT_DIR`. SBOM artifacts are kept under
`ARTIFACT_DIR/artifacts/<job-id>/`. Temporary work directories are created under
`ARTIFACT_DIR/work/` and removed after each attempt.

## 2. Database

Create a database and a least-privilege application user. The application user
needs permission to create tables only during migration. In production you can
run migrations as a separate migration role and give the runtime role DML access
to the created tables.

Example with local PostgreSQL:

```bash
createdb cdp
export DATABASE_URL='postgresql://cdp:strong-password@127.0.0.1:5432/cdp'
```

Run migrations from the platform root:

```bash
npm run migrate
```

Migrations are SQL files in `db/migrations/`, tracked in `schema_migrations`.
They run once per database.

The schema has these tables: `jobs`, `job_logs`, `findings`, `finding_history`,
`schedules`, and `schema_migrations`.

## 3. Environment

Copy `.env.example` to `.env` and replace placeholders. Never commit `.env`.

The important values are:

| Variable | Meaning |
| --- | --- |
| `API_AUTH_TOKEN` | Bearer token for every route except `/healthz`. Use at least 24 characters. `openssl rand -hex 32` is suitable. |
| `DATABASE_URL` | PostgreSQL connection string |
| `SCAN_ALLOWED_ROOTS` | Comma-separated absolute directories that file, path, and Git targets must resolve inside |
| `SCAN_ALLOWED_HOSTS` | Comma-separated ZAP target hosts; wildcard `*.example.com` is allowed |
| `SCAN_ALLOWED_REGISTRIES` | Optional comma-separated image registry allowlist |
| `ARTIFACT_DIR` | Writable directory for SBOM artifacts and short-lived work directories |
| `CDP_PROFILES_PATH` | Path to `profiles.json` |
| `WORKER_ENABLED` | Start the worker in the server process |
| `SCHEDULER_ENABLED` | Start the interval scheduler in the server process and the separate worker process |
| `WORKER_HEARTBEAT_MS` | How often a worker refreshes the heartbeat of each running job (default 10000) |
| `STALE_JOB_MS` | Lease time before another worker recovers a job with a stale heartbeat (default 300000; at least twice `WORKER_HEARTBEAT_MS`) |
| `SEMGREP_CONFIG` | Semgrep ruleset. Profile `options.config` overrides it; if both are absent, `p/default` is used. |

The compiled server does not read `.env` automatically. Load it into the
environment before starting:

```bash
set -a
. ./.env
set +a
```

Docker Compose reads `.env` itself.

## 4. Build and run without Docker

```bash
npm ci
npm run build
npm run migrate
npm start
```

Check health:

```bash
curl -sS http://127.0.0.1:8080/healthz
# {"status":"ok"}
```

The server starts these parts:

1. Fastify REST API on `API_HOST:API_PORT`.
2. Worker loop, if `WORKER_ENABLED=true`.
3. Scheduler loop, if `SCHEDULER_ENABLED=true`.

For a separate worker process:

```bash
# Terminal 1
WORKER_ENABLED=false SCHEDULER_ENABLED=false npm start
# Terminal 2
node dist/worker.js
```

Run the separate worker only once when it also owns the scheduler
(`SCHEDULER_ENABLED` applies to the worker process too). Multiple workers can
share the job queue because job claims use `FOR UPDATE SKIP LOCKED`.

## 5. Install scanner interfaces

CDP calls the documented interfaces below. Put each executable on the worker
`PATH`, or extend the container image with reviewed versions. Check with:

```bash
node dist/cli/index.js tools
```

`yes (/path/to/binary)` means the executable was found and is executable.
`file-ingest` means the adapter reads an alert file and needs no binary.

### Semgrep

- Official documentation: <https://docs.semgrep.dev/getting-started/cli>
- Recommended install from the documentation: `pipx install semgrep`
- Command used by the adapter:
  `semgrep scan --config <config> --json --output <file> --metrics=off <target>`
- Ruleset precedence: profile `options.config`, then `SEMGREP_CONFIG`, then
  `p/default`. The example `p/default` fetches Semgrep registry rules. Review
  licenses of every ruleset before production use. For an offline or reviewed
  setup, point the option or environment variable at an absolute path to local
  Semgrep rules.
- The adapter does not apply fixes. It may include a Semgrep `fix` suggestion
  as remediation text for a person to review.
- License: LGPL-2.1 for the Community Edition engine. Some registry rules have
  other licenses; check their metadata.

### Trivy

- Official documentation: <https://trivy.dev/docs/latest/getting-started/installation/>
- Verify with `trivy --version`.
- Commands used:
  - `trivy fs --scanners vuln,misconfig,secret --format json --output <file> --exit-code 0 --disable-telemetry <path>`
  - `trivy image --scanners vuln --format json --output <file> --exit-code 0 --disable-telemetry <image>`
  - `trivy fs --format cyclonedx --output <sbom.cdx.json> --exit-code 0 --disable-telemetry <path>`
- Vulnerability and Java databases must be downloadable or pre-populated in
  the worker cache. For offline use, set `TRIVY_CACHE_DIR` and pre-fetch the
  databases. Use `trivy image --download-db-only` and check the official docs
  for your Trivy version.
- Private registries: pass credentials through the environment names in
  `TOOL_ENV_PASSTHROUGH`; do not put credentials in a target string.
- License: Apache-2.0.

### Gitleaks

- Official repository: <https://github.com/gitleaks/gitleaks>
- Use v8.19.0 or newer. Older versions do not have the `git` and `dir`
  subcommands used by the adapter.
- Commands used:
  - History: `gitleaks git --report-format json --report-path <file> --redact --no-banner --exit-code 0 <repo>`
  - Directory: `gitleaks dir ... <path>`
  - Staged pre-commit: `gitleaks git --pre-commit --staged ... <repo>`
- License: MIT.

### TruffleHog

- Official repository: <https://github.com/trufflesecurity/trufflehog>
- Use TruffleHog v3.
- Commands used:
  - `trufflehog git file://<repo> --json --no-update --results=verified,unknown,unverified`
  - `trufflehog filesystem <path> --json --no-update --results=verified,unknown,unverified`
- The adapter reads JSON lines from standard output and discards `Raw`,
  `RawV2`, and `Redacted`. It does not pass `--fail`, so exit code 0 can include
  findings or non-fatal scan errors. Review logs for source errors.
- TruffleHog may contact external services to verify credentials when the
  verification is enabled. Use the profile option `noVerification: true` to add
  `--no-verification` if your environment forbids that outbound traffic.
- License: AGPL-3.0 since v3. Running it as a separate process does not change
  its license. Review AGPL obligations before distributing a bundled image.

### OWASP ZAP baseline

- Official documentation: <https://www.zaproxy.org/docs/docker/baseline-scan/>
- The worker needs an executable command named `zap-baseline.py`.
- Command used:
  `zap-baseline.py -t <url> -J <report.json> -m <minutes> -I`
- The official ZAP Docker image includes `zap-baseline.py`. The platform image
  does not include Java or ZAP. A wrapper that invokes Docker must make the
  worker's work directory available to ZAP at the same report path and must
  return ZAP's exit code. Test the wrapper with a non-production URL first.
- The adapter accepts exit codes 0, 1, and 2, and still requires a valid report.
  Exit code 3 is a scan failure.
- Add the target host to `SCAN_ALLOWED_HOSTS`. If the target is inside a
  container network, run the ZAP wrapper in that network.
- Scope: passive baseline only. See [TOOL_MATRIX.md](TOOL_MATRIX.md) for limits.
- License: Apache-2.0.

### CrowdSec

- Official documentation: <https://docs.crowdsec.net/docs/cscli/cscli_alerts_list/>
- Install CrowdSec with the official packages and ensure the worker user can run
  `cscli alerts list --output json --limit 3` against the local installation.
- Command used: `cscli alerts list --output json --limit <n> --since <duration>`.
- License: MIT.

### Wazuh

- No binary is needed.
- Point the `wazuh-alerts` profile at a readable `alerts.json` file. The default
  file is `/var/ossec/logs/alerts/alerts.json` on a Wazuh manager.
- The file must be under one of `SCAN_ALLOWED_ROOTS`. For example, set
  `SCAN_ALLOWED_ROOTS=/var/ossec/logs/alerts,/srv/scan-targets` if you scan that
  path. Do not add `/` as a root.
- The adapter reads the file once per job. It stops with `PARSE_ERROR` if the
  file has invalid JSON or exceeds `maxLines`.
- License: GPL-2.0 for most Wazuh code, with AGPL-3.0-or-later components. CDP
  only reads alert files and does not distribute Wazuh.

### Falco

- No binary is needed.
- Configure Falco with `json_output: true` and a file output, or otherwise place
  one JSON alert object per line in a readable file. Point the `falco-events`
  profile at that file. The file must be under `SCAN_ALLOWED_ROOTS`.
- Falco 0.44 removed `grpc_output`; CDP does not use gRPC.
- License: Apache-2.0.

### OWASP ASVS and Cheat Sheet Series

- No installation is needed. The official ASVS 5.0 flat JSON and CWE mapping are
  in `data/`.
- To update the data, review the official sources, replace the files, and rerun
  the tests. See [TOOL_MATRIX.md](TOOL_MATRIX.md) for sources and license.
- License: CC BY-SA 4.0. See [NOTICE](../NOTICE).

## 6. Docker Compose

```bash
cp .env.example .env
# Set API_AUTH_TOKEN and POSTGRES_PASSWORD. Leave DATABASE_URL as a placeholder:
# Compose overrides it with the db service address.
mkdir -p workspaces
docker compose up --build -d
docker compose logs -f api
```

The `api` container:

- runs as UID/GID 10001;
- starts with a read-only root filesystem;
- drops all Linux capabilities;
- mounts `./workspaces` read-only at `/app/workspaces`;
- stores SBOM artifacts and the Trivy cache in the `cdp-artifacts` volume
  (`TRIVY_CACHE_DIR=/app/artifacts/trivy-cache`);
- runs migrations through `docker/entrypoint.sh` before starting the server.

The Compose file does not bundle scanners. Extend `docker/Dockerfile` in a child
image if you want them inside the container. Pin versions and verify licenses.
Alternatively, mount reviewed static binaries read-only into `/usr/local/bin`
for workers that do not need Java or Python.

## 7. Post-install checks

```bash
# From the platform root with environment loaded:
node dist/cli/index.js migrate
node dist/cli/index.js tools
npm test
curl -sS http://127.0.0.1:8080/healthz
```

Then run one real profile on a known-safe test target:

```bash
node dist/cli/index.js scan --profile wazuh-alerts \
  --target "$PWD/tests/fixtures/wazuh.jsonl" --wait --fail-on high
```

This fixture is synthetic. It checks the file adapter, normalization, storage,
and gate exit code. It is not a test of a live Wazuh manager.

For each external scanner, run a scan on a disposable test repository and
inspect `job status`, `job logs`, and the stored evidence before using it in
production.

## 8. Upgrades

1. Read the release notes of each scanner you use.
2. Back up PostgreSQL and `ARTIFACT_DIR`.
3. Deploy the new platform version and run migrations.
4. Run `npm test` and `TEST_DATABASE_URL=... npm run test:postgres`.
5. Run one scan per enabled profile and check for new `PARSE_ERROR` or
   `TOOL_EXIT_ERROR` entries.
6. Keep the previous platform image available for rollback. Database
   migrations are forward-only in 0.1.0; restore from backup to roll back.
