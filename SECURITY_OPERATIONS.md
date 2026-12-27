# Security operations runbook

This runbook covers the Cyber Defense Platform (CDP) service. It does not
replace the runbooks of the scanners, Wazuh, CrowdSec, Falco, or your incident
response plan.

## 1. Service checks

Startup:

```bash
set -a; . ./.env; set +a
node dist/cli/index.js migrate
npm start
```

Check every service on a schedule:

| Check | Healthy sign | Action when unhealthy |
| --- | --- | --- |
| `GET /healthz` | `200 {"status":"ok"}` | Check PostgreSQL, network, and API logs |
| `GET /api/v1/tools` | Required tools show `available: true` | Install or mount the binary, fix `PATH` |
| Jobs list | No `queued` job older than one scan interval | Check worker is running and logs for claim errors |
| Job errors | No repeated `TOOL_NOT_FOUND`, `PARSE_ERROR`, or `TOOL_EXIT_ERROR` | See section 8 |
| Disk on `ARTIFACT_DIR` | Enough free space for SBOMs and temporary work | Free space or move the volume |
| PostgreSQL | Connections below limit, backups succeed | Scale or fix before queue builds up |

No metrics endpoint exists in 0.1.0. Use structured JSON logs, API polling, and
your process supervisor for monitoring.

## 2. Daily operator workflow

1. Review failed and timed-out jobs. Each has `errorCode` and `errorMessage`.
2. Review new `open` findings by severity. Read `verificationStatus` and
   `evidence`. A `high` finding is not automatically a confirmed vulnerability.
3. Triage each finding:
   - `confirmed`: a person reproduced or validated it. Verification becomes
     `human_confirmed`.
   - `false_positive`: not a real issue. A note is required.
   - `accepted_risk`: real but accepted for now. A note is required.
   - `resolved`: manually fixed or no longer applicable. A later scan that sees
     it again reopens it.
4. Use `GET /api/v1/findings/:id/history` for the audit trail.
5. Check that scheduled scans ran recently and their targets still exist.

A finding that was already `confirmed` keeps that status when the same tool
reports it again. If a later scan no longer reports it in an `autoResolve`
profile, the status becomes `resolved` and verification stays as recorded. If it
reappears later, it reopens as `open` and its verification resets to the new
detection's value, normally `unverified`.

Alert-ingestion profiles (`wazuh-alerts`, `falco-events`, `crowdsec-alerts`,
`secrets-staged`, `sbom`) have `autoResolve: false`. Their old findings stay
open or triaged until a person changes them.

## 3. Job operations

### Rerun a scan

After a job reaches a terminal state, queue the same request again:

```bash
curl -sS -X POST "$API/api/v1/scans" \
  -H "Authorization: Bearer $API_AUTH_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"profileId":"secrets-git","target":"/srv/repos/app"}'
```

If an active job exists, the API returns it with `created: false`. A finished
job does not block a new run.

### Retries and timeouts

- Retryable tool exits and timeouts are retried while `attempts <= maxRetries`.
- Backoff starts at `RETRY_BASE_MS` and doubles per attempt, capped at 60
  seconds. With the default, the first retry waits 2 seconds.
- Parse errors, invalid profile options, and missing tool binaries are not
  retried. Fix the cause and rerun.
- Final timeout status is `timed_out`. Other final failures are `failed`.
- Inspect `GET /api/v1/jobs/:id/logs`. Messages are redacted.

### Cancel a job

```bash
curl -sS -X POST "$API/api/v1/jobs/<job-id>/cancel" \
  -H "Authorization: Bearer $API_AUTH_TOKEN"
```

- A queued job becomes `cancelled` immediately.
- A running job gets `cancelRequestedAt`. The worker checks this field and sends
  `SIGTERM` to the tool, then `SIGKILL` after 3 seconds if needed.
- The job ends as `cancelled`. Check the status after a few seconds.

### Recover a stale `running` job

Each worker sends a heartbeat for every running job. If a worker crashes or is
killed before it records an outcome, another worker's next poll finds the
expired lease (older than `STALE_JOB_MS`, default 300000 ms) and recovers it:

- if attempts remain, the job becomes `queued` with `WORKER_LOST` and runs
  again;
- after the final attempt, the job becomes `failed` with `WORKER_LOST`;
- if a cancel was requested, the job becomes `cancelled` with `CANCELLED`.

A clean `SIGTERM` shutdown is separate: the worker aborts active attempts and
requeues them with `WORKER_SHUTDOWN`. Each recovery writes a job log entry.
The worker rejects a configuration where `STALE_JOB_MS` is less than twice
`WORKER_HEARTBEAT_MS`.

A paused worker, a long event-loop block, or a database outage longer than the
lease can let another worker start the same job again. Keep the lease
comfortably above normal pauses. If you must pause a worker host for longer than
`STALE_JOB_MS`, stop the worker cleanly first.

Automatic recovery needs a running worker. If no worker can tick, confirm no
worker still owns the job and use the database owner role for manual recovery:

```sql
-- Requeue after confirming no worker owns this job.
UPDATE jobs
SET status = 'queued',
    scheduled_at = now(),
    started_at = NULL,
    finished_at = NULL,
    heartbeat_at = NULL,
    error_code = 'WORKER_LOST',
    error_message = 'Requeued manually after worker loss',
    updated_at = now()
WHERE id = '<job-id>'
  AND status = 'running'
  AND cancel_requested_at IS NULL
RETURNING id, status, attempts;

-- If the job had a pending cancel request:
UPDATE jobs
SET status = 'cancelled',
    finished_at = now(),
    heartbeat_at = NULL,
    error_code = 'CANCELLED',
    error_message = 'Cancelled after worker loss',
    updated_at = now()
WHERE id = '<job-id>'
  AND status = 'running'
  AND cancel_requested_at IS NOT NULL
RETURNING id, status;
```

Record the manual action in your operations log. Temporary work directories
under `ARTIFACT_DIR/work/<job-id>/` can be removed after no worker owns the job.

## 4. Token rotation

1. Generate a new token: `openssl rand -hex 32`.
2. Update `API_AUTH_TOKEN` in the secret store or `.env`.
3. Restart the API process so the new value is loaded.
4. Update every API client, CI secret, and pre-commit environment.
5. Confirm the old token returns `401`.
6. Check API logs for unexpected `401` responses after rotation.

All tokens are equivalent. Rotation breaks all clients until they get the new
value. Do not keep the old token active.

## 5. Schedules

- Create a schedule through `POST /api/v1/schedules`. Minimum interval is 60
  seconds.
- A schedule creates one job per due time. Active-job deduplication prevents two
  overlapping jobs for the same profile and target.
- If the profile or target becomes invalid, the scheduler logs an error and
  advances `nextRunAt` without creating a job. The schedule stays enabled.
- Alert ingestion is a snapshot. Running `wazuh-alerts` or `falco-events` every
  five minutes reads the whole configured file each time. Keep alert files
  rotated and within `maxLines`, or use a smaller exported batch. Old alerts are
  not deleted by CDP.
- Deleting a schedule does not cancel jobs it already created.

Example schedule:

```bash
curl -sS -X POST "$API/api/v1/schedules" \
  -H "Authorization: Bearer $API_AUTH_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"nightly secrets","profileId":"secrets-git","target":"/srv/repos/app","intervalSeconds":86400}'
```

## 6. Scope and allowlist changes

- Update `SCAN_ALLOWED_ROOTS`, `SCAN_ALLOWED_HOSTS`, or
  `SCAN_ALLOWED_REGISTRIES` only after review. Restart API and worker processes
  after a change.
- Queued jobs keep the target and options captured at creation. Changing
  `profiles.json` affects new jobs only until the process reloads profiles.
  Restart the worker to load profile changes.
- Existing schedules store their target. Revalidate them after you narrow an
  allowlist.

## 7. Tool and platform upgrades

For each scanner update:

1. Read upstream release notes for CLI and output changes.
2. Install the new version on a staging worker.
3. Run the profile on a disposable target.
4. Check job status. `succeeded` with plausible finding counts is required.
5. Inspect logs for warning lines and new `PARSE_ERROR` values.
6. Compare evidence shape and severity mapping with the previous version.
7. Roll out to production workers one at a time.
8. Confirm that no job is left `running` while replacing a worker; stop the
   worker gracefully first.

For a platform update, follow [docs/INSTALLATION.md](docs/INSTALLATION.md),
section 8. Migrations in 0.1.0 are forward-only.

## 8. Common job errors

| Error code | Cause | Action |
| --- | --- | --- |
| `TOOL_NOT_FOUND` | Binary is not on worker `PATH` | Install it or fix `PATH`; check `GET /api/v1/tools` |
| `TOOL_SPAWN_FAILED` | Binary not executable or wrong architecture | Check file mode, dynamic libraries, architecture |
| `TOOL_EXIT_ERROR` | Tool exited outside accepted codes | Read redacted stderr in the error and logs; test the command manually on a safe target |
| `TIMEOUT` | Tool exceeded profile `timeoutMs` | Check target size, network, database cache; adjust the profile after review |
| `REPORT_MISSING` | Tool exited successfully but wrote no report | Check output flags, mount points, disk space, and tool version |
| `PARSE_ERROR` | Output shape does not match the adapter | Check tool version and output flag; do not ignore silently |
| `OUTPUT_TOO_LARGE` | Report or stdout exceeded `MAX_OUTPUT_BYTES` | Narrow the target or raise the limit deliberately |
| `INVALID_INVOCATION` | Profile options failed adapter validation | Fix `profiles.json`; compare with the adapter limits |
| `ARTIFACT_ERROR` | SBOM copy or checksum failed | Check `ARTIFACT_DIR` permissions and free space |
| `FILESYSTEM_ERROR` | Work directory could not be created | Check `ARTIFACT_DIR` permissions and free space |
| `CANCELLED` | Operator cancelled | No action unless cancellation was unexpected |
| `WORKER_SHUTDOWN` | Worker stopped during an attempt | Job is requeued; it runs on the next worker poll |
| `WORKER_LOST` | Worker heartbeat expired during a running attempt | Automatic recovery requeues or fails the job; check worker crash logs and host health |

For `TARGET_NOT_ALLOWED`, `TARGET_NOT_FOUND`, and `TARGET_NOT_GIT`, fix the
request or allowlist. These are API errors and do not create jobs.

## 9. Data retention

| Data | Location | Retention in 0.1.0 |
| --- | --- | --- |
| Jobs and parameters | `jobs` | Until manually deleted; referenced by findings |
| Job logs | `job_logs` | Tied to job lifetime, cascade delete |
| Findings and evidence | `findings` | Until manually deleted |
| Status history | `finding_history` | Tied to finding lifetime |
| Raw tool reports and work files | `ARTIFACT_DIR/work` | Deleted after each attempt |
| SBOM artifacts | `ARTIFACT_DIR/artifacts` | Kept until manually removed |
| Server logs | Process stdout/stderr | Controlled by your log collector |

Set retention to match policy. Removing a finding also removes its history.
Jobs referenced by findings cannot be deleted without handling those references
first. Do not delete evidence you need for an open investigation.

## 10. Backup and restore

Back up PostgreSQL with `pg_dump` using a consistent snapshot. Back up
`ARTIFACT_DIR/artifacts` separately if SBOM artifacts matter. Encrypt backups
and restrict access: findings can contain sensitive internal paths and redacted
but still sensitive context.

Restore test (at least quarterly):

1. Create an empty database.
2. Restore the dump.
3. Run `node dist/cli/index.js migrate` to confirm schema version.
4. Start the service against the restored database on a non-production port.
5. Check `GET /healthz`, a sample job, a sample finding, and its history.

## 11. Incident response

### Suspected leaked credential

1. Rotate or revoke the credential at the provider first. Finding and history
   records are not a substitute for revocation.
2. If the credential is in a Git repository, remove it from history and force a
   coordinated rewrite. Gitleaks history scans can confirm the old commit is
   gone from the branches you scan, but caches, forks, and clones may still hold
   it.
3. Check access logs at the provider. Revoke sessions and tokens created by the
   credential.
4. Triage the CDP finding as `confirmed`. Add a note with the rotation ticket,
   but do not paste the secret into the note.
5. Add a pre-commit hook and a server-side CI gate if they were missing.

### Suspected API token compromise

1. Rotate `API_AUTH_TOKEN` immediately and restart the API.
2. Review API logs for unexpected `POST /api/v1/scans`, schedule changes, and
   triage changes from the exposure window. Logs contain route, status, request
   ID, and time, not client identity.
3. Review jobs created in the window and their targets. Cancel running jobs.
4. Review schedules created in the window and delete unknown ones.
5. If the database was reachable, check for direct access outside the API.

### Suspected scanner or tool compromise

1. Stop the worker to stop new tool launches.
2. Disable or replace the affected tool binary.
3. Check `ARTIFACT_DIR`, `job_logs`, and recent findings for unexpected writes
   or content.
4. Rotate any credentials readable by the worker user. The worker environment
   is filtered, but the OS user may read mounted files.
5. Rebuild the worker from a clean image and install pinned tools.

### CDP token exposed in a pre-commit environment

1. Rotate `API_AUTH_TOKEN`.
2. Remove `.env` from the shell history if it was pasted or exported there.
3. Verify `.env` is not tracked: `git status --ignored` and `git ls-files .env`.

## 12. Capacity and performance

- `WORKER_CONCURRENCY` limits active tool processes per worker. Start with 1 or
  2. Scanners such as Trivy and ZAP are heavy.
- Job claiming uses `FOR UPDATE SKIP LOCKED`; multiple worker processes can run
  safely against one database. Start the scheduler in one process, or accept
  that duplicate scheduling attempts are suppressed by schedule advance and
  active-job dedupe.
- API and worker poll intervals control database load. Defaults are 1 second
  for the worker and 5 seconds for the scheduler.
- Finding writes create history and use a unique fingerprint. Large ZAP or Trivy
  scans can create thousands of findings; allow time and database capacity.
- `MAX_OUTPUT_BYTES` protects memory. Raising it raises worker memory risk.
- `MAX_LOG_BYTES` bounds captured stderr. Long stderr is truncated.
