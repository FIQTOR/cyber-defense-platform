# Implementation roadmap

## Phase 0: Design and verification (complete)

- Verify official CLI flags, output formats, and licenses for all ten sources.
- Define the finding schema, job state machine, and trust boundaries.
- Record integration limits in `docs/TOOL_MATRIX.md`.

## Phase 1: Working core (complete in 0.1.0)

- TypeScript project, configuration, structured logging.
- Normalized findings, redaction, severity and confidence policy.
- Adapters for Semgrep, Trivy, Gitleaks, TruffleHog, ZAP baseline, Wazuh
  alerts, CrowdSec `cscli`, and Falco JSON alerts.
- ASVS 5.0 and Cheat Sheet Series reference enrichment.
- PostgreSQL and in-memory repositories.
- Worker with asynchronous jobs, retries, timeouts, cancellation, dedupe,
  logs, evidence, status history, and automatic resolution.
- Fixed-interval scheduler.
- REST API and CLI.
- Unit, engine, API, and optional PostgreSQL integration tests.
- Dockerfile, Compose file, GitHub Actions workflow, pre-commit hook,
  security and operations documentation.

## Phase 2: Hardening (next)

- Add a real web UI for triage, finding trends, and job control.
- Add a queue backend for high concurrency if PostgreSQL polling is not enough.
- Add API rate limiting and optional OIDC/SSO in front of the bearer token.
- Add artifact encryption and retention policies for SBOMs.
- Add read-only database roles and row-level separation by project or tenant.
- Add signed tool binaries and checksum verification to the worker image.
- Add cron expressions to schedules.
- Add LDAP/AD or OIDC authenticated ZAP scans and deliberate active scan
  profiles with explicit operator approval.

## Phase 3: Extended coverage

- Add alert forwarding endpoints with per-source tokens for Wazuh, Falco, and
  CrowdSec push streams.
- Add webhook and email alerting with retry and dead-letter storage.
- Add finding assignment, comments, and SLA tracking.
- Add SARIF export and GitHub code scanning upload.
- Add policy-as-code gates for CI based on severity, CWE, and age.
- Add Kubernetes deployment manifests and Helm chart.

## Non-goals

- Writing a new SAST, DAST, secret detector, SIEM, EDR, or firewall engine.
- Hiding incomplete coverage. Every adapter documents what it can and cannot
  observe.
- Auto-remediating or auto-blocking without an explicit operator decision.
