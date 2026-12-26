# Architecture

## Purpose

Cyber Defense Platform (CDP) runs security tools and keeps their results in one
findings model. It does not reimplement scanners. Each tool stays an independent
process. An adapter translates between the tool interface and the platform
interface.

CDP is API-first. A TypeScript service exposes a REST API, runs asynchronous
jobs, runs the scheduler, and serves reports. A CLI uses the same engine and
repository. There is no web user interface in version 0.1.0.

## Design principles

- **Tools are external.** An adapter declares the exact command and output
  fields it uses. If a binary is missing, the job fails with a clear error. No
  adapter returns sample or invented findings.
- **Evidence is untrusted input.** Tool output can contain secrets, control
  characters, or large payloads. The runner captures bounded output, redacts
  it, and keeps only a small evidence object. Raw reports are deleted after
  parsing, except declared artifacts such as SBOM files.
- **Verification is explicit.** A tool result starts as `unverified`. Only a
  live credential check may set `tool_verified`. Only a person may set
  `human_confirmed`. A finding status is separate from verification.
- **Scope is controlled by the server.** Profiles select the tool and target
  kind. A scan target must pass path, URL, or image validation. Callers cannot
  pass extra command arguments.
- **One active job per scope.** A partial unique index on active jobs prevents
  duplicate work, including across API and CLI processes.

## Components

```text
                 +-----------------------------+
  REST client -> | apps/api (Fastify)          | -> PostgreSQL
  CLI         -> | src/cli + ScanService       |       jobs, logs, findings,
                 +--------------+--------------+       history, schedules
                                |
                 +--------------v--------------+
                 | engine                      |
                 |  Worker   Scheduler         |
                 |  Runner   Redaction         |
                 +--------------+--------------+
                                |
          +---------------------+---------------------+
          |                     |                     |
   ToolAdapter           ToolAdapter           ToolAdapter
   semgrep               trivy                 gitleaks / trufflehog
   zap-baseline          wazuh (alert file)    falco (alert file)
   cscli (CrowdSec)      ASVS + Cheat Sheets (knowledge enrichment)
```

| Path | Responsibility |
| --- | --- |
| `src/core/` | Domain types, severity policy, redaction, finding builder, errors, validation |
| `src/adapters/` | One adapter per external interface plus a registry |
| `src/knowledge/` | OWASP ASVS and Cheat Sheet reference enrichment |
| `src/engine/` | Profile loading, job runner, worker loop, scheduler, scan service |
| `src/persistence/` | Repository contract, in-memory repository, PostgreSQL repository, migrations |
| `src/api/` | Fastify application and routes |
| `src/cli/` | Operator CLI |
| `config/profiles.json` | Scan profiles |
| `data/` | Official OWASP ASVS 5.0 data and derived CWE reference map |
| `db/migrations/` | SQL schema |
| `scripts/`, `.github/workflows/` | Pre-commit hook and CI/CD examples |
| `tests/` | Unit, engine, API, and optional PostgreSQL integration tests |

## Job lifecycle

```text
queued --claim--> running --success--> succeeded
  |                  |--retryable error--> queued (later scheduled_at)
  |                  |--final error------> failed
  |                  |--timeout-----------> queued / timed_out
  |                  +--cancel------------> cancelled
  +--cancel queued--> cancelled
```

- The worker claims a due job atomically and increments `attempts`.
- A failed attempt is retried while `attempts <= max_retries`. The retry uses
  exponential backoff from `RETRY_BASE_MS`, capped at 60 seconds.
- Timeouts terminate the tool process. They follow the same retry rule.
- Cancellation of a queued job is immediate. For a running job, the API sets
  `cancel_requested_at`; the worker polls this field and terminates the
  process. This also works when the API and worker are separate processes.
- Logs and errors are redacted and size-limited before storage.
- Fine-grained timestamps use the service clock. Tests inject a clock and a
  short retry delay.

## Finding model

Each normalized finding has these fields:

| Field | Notes |
| --- | --- |
| `id` | UUID assigned when the finding is first stored |
| `fingerprint` | SHA-256 of tool, rule, asset, file, line, and an optional stable event key |
| `tool`, `ruleId` | Source tool and its rule or detector identifier |
| `title`, `description` | Normalized text |
| `cwe`, `cve` | Arrays of identifiers when the tool supplies them |
| `asset` | Host, path, image, or endpoint group |
| `file`, `line`, `endpoint` | Location when applicable |
| `severity` | `critical`, `high`, `medium`, `low`, `info`, or `unknown` |
| `confidence` | `high`, `medium`, `low`, or `unknown` |
| `evidence` | Small, redacted structured object |
| `detectedAt` | Time reported by the tool, or discovery time if the tool has none |
| `firstSeenAt`, `lastSeenAt` | Platform observation times |
| `remediation` | Tool guidance or a mapped OWASP Cheat Sheet pointer |
| `verificationStatus` | `unverified`, `tool_verified`, or `human_confirmed` |
| `status` | `open`, `confirmed`, `false_positive`, `accepted_risk`, or `resolved` |
| `asvs` | Reference ASVS 5.0 requirement IDs when a CWE mapping exists |
| `references` | Adapter references plus ASVS and Cheat Sheet URLs |
| `scopeKey`, `firstJobId`, `lastJobId` | Tracking and automatic resolution |

### Deduplication

`fingerprint` is unique. A repeated observation updates `lastSeenAt` and
`lastJobId`; it does not create a new finding. A `resolved` finding reopens when
it is seen again. `correlationKey` groups related findings (for example, the
same CVE on the same asset) but different tools are not merged automatically,
because their evidence differs.

After a successful scan of a profile with `autoResolve: true`, open findings in
the same `scopeKey` that were not seen in that job become `resolved`, with a
history record. Alert-ingestion profiles set `autoResolve: false`, so old alerts
are not closed when a newer batch arrives.

### Severity policy

Adapters map tool-native severity. Where a tool has no severity scale, the
policy is explicit:

- Gitleaks secret detection: `high`, confidence `high`.
- TruffleHog: `high` and `tool_verified` when `Verified` is true; otherwise
  `medium`, confidence `medium`, and `unverified`.
- CrowdSec: `high` when a remediation decision is attached, otherwise `medium`.
- Wazuh rule level: 12+ `critical`, 8-11 `high`, 5-7 `medium`, 3-4 `low`,
  lower `info`.
- Falco priority: Emergency/Alert/Critical `critical`, Error `high`, Warning
  `medium`, Notice `low`, Information/Debug `info`.

These are platform policy choices, not claims made by the source tool.

## Persistence

PostgreSQL is the production store. The schema contains `jobs`, `job_logs`,
`findings`, `finding_history`, and `schedules`. JSONB stores bounded evidence
and job summaries. Migrations are plain SQL and tracked in `schema_migrations`.

The in-memory repository implements the same contract for tests and local
experiments. It is not durable and must not be used in production.

## Security boundaries

- The API requires a bearer token. `/healthz` is public.
- The worker executes fixed binaries with `shell: false`. Profile options are
  validated per adapter; request bodies cannot append arguments.
- Filesystem targets must resolve under `SCAN_ALLOWED_ROOTS`. Symlinks are
  resolved before the check.
- URL targets must use HTTP or HTTPS, must not include credentials, and must
  match `SCAN_ALLOWED_HOSTS`. The supplied ZAP profile is passive baseline only.
- Tests use recorded tool output and fake local adapters. Live tool installs
  and live scans are operator responsibilities.

## Limits in version 0.1.0

- ZAP integration runs `zap-baseline.py` only. It does not perform active
  attacks or a general rate-limit test. Rate limiting must be tested separately.
- Wazuh and Falco adapters read alert files. They do not deploy or manage those
  products. Falco gRPC output is not used because Falco 0.44 removed it.
- CrowdSec reads alerts through `cscli`; it does not block IPs or change
  decisions.
- ASVS and Cheat Sheet Series are knowledge sources. They add references and
  remediation text. They are not scanners.
- Scheduling uses fixed intervals, not cron expressions.
- A single API process is assumed for consistent API rate limits and token
  management. Multiple workers can share the database safely.
