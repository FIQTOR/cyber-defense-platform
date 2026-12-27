# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-27

Initial backend and CLI release of Cyber Defense Platform.

### Added
- Tool adapters for Semgrep, Trivy (vulnerabilities, misconfigurations, secrets, and CycloneDX SBOM), Gitleaks, TruffleHog, OWASP ZAP baseline, Wazuh alerts, CrowdSec `cscli`, and Falco JSON alerts.
- OWASP ASVS 5.0 and OWASP Cheat Sheet Series enrichment mapped by CWE using bundled data in `data/`.
- Unified scan engine with asynchronous job queue, atomic claiming, retries with backoff, timeouts, cancellation, deduplication, worker heartbeats and stale-job recovery, fixed-interval schedules, profiles, redacted logs, sanitized evidence, and SBOM artifact retention.
- Finding lifecycle with stable SHA-256 fingerprints, deterministic correlation keys, CWE/CVE normalization, status history, manual triage (`confirmed`, `false_positive`, `accepted_risk`, `resolved`), auto-resolve for rescan-safe profiles, and reopen on reappearance.
- PostgreSQL 16 persistence with forward-only SQL migrations (`001_init.sql`, `002_job_heartbeat.sql`, `003_findings_last_job_idx.sql`) and an in-memory repository for tests.
- REST API (Fastify) with timing-safe bearer authentication, security headers, strict query validation, artifact download containment, and summary reports.
- Operator CLI (`cdp migrate`, `cdp tools`, `cdp scan`, `cdp job`) with `--wait`, paginated `--fail-on` severity gate (excluding `false_positive`, `accepted_risk`, and `resolved` findings), and graceful `SIGINT`/`SIGTERM` handling.
- Pre-commit secret gate scripts (`scripts/pre-commit.sh`, `scripts/install-git-hooks.sh`), GitHub Actions CI, Dependabot config with cooldown, Dockerfile, and Docker Compose setup.

### Security & Reliability
- Central secret redaction across text, URLs of any scheme (including `postgresql://`), expanded query parameters, structured log fields, and evidence objects with safe property definition.
- Process-group termination on POSIX platforms and tool-scoped environment variable passthrough (`TRIVY_*`, `SEMGREP_*`, `GITLEAKS_*`, `TRUFFLEHOG_*`).
- Strict `stdout`/`stderr` byte bounding, early termination on oversized `stdout`, and `lstat` + `realpath` containment checks for tool reports and retained artifacts.
