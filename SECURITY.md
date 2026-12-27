# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes, security fixes |
| Earlier | No |

Version 0.1.0 is an initial backend release. It has automated tests but has not
had an independent security audit. Run it in your own threat model before
production use.

## Report a vulnerability

Use GitHub private vulnerability reporting in the repository where this code is
hosted. Do not open a public issue for a vulnerability. Include:

- affected version or commit;
- affected component and route or adapter;
- reproduction steps with non-destructive test data;
- impact and any known mitigation.

Do not include live credentials, personal data, or third-party system data in a
report. If a credential was exposed, rotate it before you report.

## Security model

### Authentication and access

- Every API route except `GET /healthz` requires `Authorization: Bearer
  <API_AUTH_TOKEN>`. Token comparison uses SHA-256 digests and a timing-safe
  compare.
- There is one shared operator token. There are no user accounts, roles, or
  per-tenant separation in 0.1.0. Anyone with the token has full operator access.
- TLS is not terminated by the process. Put the API behind a trusted reverse
  proxy. The default bind address is `127.0.0.1`.
- No CORS headers are sent. Browser-based cross-origin access is denied.
- The API has no built-in rate limiter. Apply one at the reverse proxy if the
  API is reachable by untrusted clients.

### Tool execution

- Adapters invoke fixed commands with `spawn(..., { shell: false })`.
- API callers choose a profile and a target. They cannot supply command-line
  arguments. Profile options are read from the administrator-controlled
  `profiles.json`; each adapter validates its own options.
- Filesystem targets must be absolute, exist, resolve through symlinks, and stay
  under `SCAN_ALLOWED_ROOTS`.
- URL targets must be HTTP(S), have no userinfo, and match `SCAN_ALLOWED_HOSTS`.
  Query parameters with secret-like names are rejected.
- Image references must be syntactically valid. If `SCAN_ALLOWED_REGISTRIES` is
  set, the registry must match.
- Scanner processes get a small allowlisted environment. `API_AUTH_TOKEN` and
  `DATABASE_URL` are explicitly removed even if an operator adds a broad
  passthrough entry.
- This is not a sandbox. A scanner runs with the worker's operating-system
  permissions and can read anything that user can read and can use the network
  unless you restrict it. Run the worker in a container or VM with a narrow
  filesystem view and network policy. Do not scan untrusted content on a host
  that holds other secrets.

### Secrets and evidence

- Secret tools run with redaction flags where the tool supports them:
  Gitleaks `--redact`, and Trivy secret values are never copied into evidence.
- TruffleHog output contains raw secret fields. The adapter reads the process
  output in memory, keeps only detector and location metadata, and does not
  persist the raw standard output. Raw tool reports are deleted after parsing.
- Semgrep, Wazuh, Falco, ZAP, and CrowdSec evidence passes through a central
  redactor. Key-value secrets, common token patterns, private key blocks,
  authorization headers, URL credentials, and secret-like query values are
  masked. Evidence is bounded in depth, key count, array length, and string
  length.
- Redaction is best-effort pattern matching. It cannot detect every secret
  format, novel token scheme, or secret written without a recognizable context.
  Treat stored evidence as sensitive. Restrict database access and back it up
  with encryption.
- Raw reports and work directories are removed after each attempt. Retained
  SBOM artifacts are written with mode `0600` under `ARTIFACT_DIR/artifacts/`.
  They can contain package names, versions, and internal component names.
- API logs and job logs do not include request bodies or authorization headers.
  Job error messages include bounded, redacted tool stderr.

### Findings and verification

- A tool detection is stored as `unverified` unless the tool performs a real
  verification check. TruffleHog `Verified: true` becomes `tool_verified`.
- `human_confirmed` is set only through an explicit status change to
  `confirmed`.
- `severity: high` for a finding does not mean it is a confirmed
  vulnerability. Read `verificationStatus` and `evidence`.
- A finding is evidence, not a verdict. Validate before you block a release or
  disable a service based on it.

### Data integrity

- Findings are upserted by a stable SHA-256 fingerprint. A repeated observation
  does not create a duplicate.
- Status changes and automatic resolution write an append-only history row with
  the actor and note.
- The API never accepts a finding from a caller. Findings come only from an
  adapter's parsed tool output.

## Known limitations

- **Stale-job recovery uses heartbeats.** A running job whose worker heartbeat
  is older than `STALE_JOB_MS` (default 5 minutes) is requeued or failed
  automatically. A paused worker or a database outage longer than that lease
  can cause a duplicate attempt. See
  [SECURITY_OPERATIONS.md](SECURITY_OPERATIONS.md) for tuning and manual
  recovery.
- **No login or RBAC.** One bearer token protects all routes.
- **No built-in alert delivery.** CI failures, API polling, and log collection
  are the alert channels.
- **No built-in rate limiting or TLS.**
- **File-ingest adapters read a snapshot.** A file can change while it is read;
  malformed JSON lines fail the job instead of being dropped.
- **ZAP baseline is passive.** It cannot find most injection flaws, broken
  access control, or rate-limit gaps. Use a controlled active test only with
  written authorization.
- **Tool coverage depends on upstream tools and rules.** A clean scan is not
  proof that an asset is secure.
- **No live scanner test in this repository's automated tests.** Fresh tool
  versions can change output fields and cause `PARSE_ERROR`. Stage upgrades and
  run a real scan before production rollout.

## Licensing and distribution

CDP calls external tools as separate processes and does not include their
source code. TruffleHog is AGPL-3.0. Wazuh includes AGPL-3.0-or-later
components. If you redistribute a container image with those tools, review
their license obligations. See [NOTICE](NOTICE) and
[docs/TOOL_MATRIX.md](docs/TOOL_MATRIX.md).

OWASP ASVS data in `data/` is CC BY-SA 4.0. Keep the attribution in
[NOTICE](NOTICE) when you redistribute it.

## Deployment checklist

- [ ] Set a random `API_AUTH_TOKEN` of at least 32 bytes. Do not reuse a token
      from another system.
- [ ] Store `.env` outside version control with mode `0600`.
- [ ] Put TLS and request rate limiting in front of the API.
- [ ] Bind PostgreSQL and the API to private interfaces.
- [ ] Use a dedicated database user. Grant only the privileges it needs.
- [ ] Keep `SCAN_ALLOWED_ROOTS` as narrow as possible. Never use `/`, `/home`,
      or a broad shared directory.
- [ ] Restrict `SCAN_ALLOWED_HOSTS` and `SCAN_ALLOWED_REGISTRIES` where possible.
- [ ] Run the worker as a non-root user with a read-only root filesystem and
      dropped capabilities. Compose does this for the API container.
- [ ] Mount scan targets read-only.
- [ ] Restrict worker outbound network access to required registries, package
      mirrors, and CrowdSec/TruffleHog verification endpoints.
- [ ] Back up PostgreSQL and `ARTIFACT_DIR`. Encrypt backups.
- [ ] Set log and artifact retention to match your policy.
- [ ] Install the pre-commit hook only alongside a server-side CI gate. A local
      hook can be bypassed with `git commit --no-verify`.
- [ ] Review tool and ruleset licenses before distribution.
