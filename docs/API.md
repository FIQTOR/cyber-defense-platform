# API reference

Base path: `/api/v1`. All routes except `GET /healthz` require:

```http
Authorization: Bearer <API_AUTH_TOKEN>
```

The API accepts and returns JSON. Request bodies are limited to 1 MiB. Error
responses have this shape:

```json
{
  "error": {
    "code": "VALIDATION_CODE",
    "message": "Human-readable message"
  }
}
```

Common status codes: `400` invalid input, `401` missing or invalid token,
`404` not found, `409` not used in 0.1.0, `413` body too large, `500` internal
error. Unknown errors do not expose stacks or tool output.

Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Cache-Control: no-store`, and `Referrer-Policy: no-referrer`. CORS is not
enabled.

## Health

### `GET /healthz` (public)

Returns `200 {"status":"ok"}` when the database answers, otherwise
`503 {"status":"unavailable"}`.

## Tools and profiles

### `GET /api/v1/tools`

Returns registered adapters with their license, upstream repository, binary,
capabilities, limits, availability on the worker `PATH`, and resolved path.
`binary: null` and `available: true` means the adapter reads a file directly.

### `GET /api/v1/profiles`

Returns scan profiles from `config/profiles.json`, including timeout, retry
limit, and `autoResolve`.

## Scans and jobs

### `POST /api/v1/scans`

Request:

```json
{
  "profileId": "secrets-git",
  "target": "/absolute/path/to/repo"
}
```

- `profileId` is required.
- `target` is required for profiles with a target kind other than `none`.
- The target is validated against the profile's target kind and the server
  allowlists.
- A profile with `autoResolve: true` marks earlier `open` or `confirmed`
  findings in the same scope as `resolved` when a scan succeeds without them.
- An active job for the same profile and target is returned instead of a
  duplicate.

Responses:

- `202 {"job": {...}, "created": true}`: new queued job.
- `200 {"job": {...}, "created": false}`: existing active job.
- `400`: `UNKNOWN_PROFILE`, `INVALID_TARGET`, `TARGET_NOT_FOUND`,
  `TARGET_NOT_ALLOWED`, `TARGET_NOT_GIT`.

Job fields include `id`, `profileId`, `tool`, `target`, `targetKind`, `status`,
`attempts`, `maxRetries`, `timeoutMs`, `scheduledAt`, `startedAt`, `finishedAt`,
`cancelRequestedAt`, `errorCode`, `errorMessage`, `resultSummary`, `source`,
`requestedBy`, `createdAt`, and `updatedAt`. Internal hash fields and profile
options are also present for authorized operators.

Job statuses: `queued`, `running`, `succeeded`, `failed`, `timed_out`,
`cancelled`.

`resultSummary` shape:

```json
{
  "findingCount": 4,
  "newFindings": 2,
  "reopenedFindings": 1,
  "resolvedFindings": 1,
  "artifacts": [
    {
      "name": "sbom.cdx.json",
      "mediaType": "application/vnd.cyclonedx+json",
      "bytes": 12345,
      "sha256": "..."
    }
  ]
}
```

### `GET /api/v1/jobs`

Query parameters: `status`, `profileId`, `limit` (1-200, default 50), `offset`.
Returns `{"jobs":[...]}` newest first.

### `GET /api/v1/jobs/:id`

Returns `{"job": {...}}` or `404 JOB_NOT_FOUND`.

### `GET /api/v1/jobs/:id/logs`

Returns `{"logs":[{"id":1,"jobId":"...","ts":"...","level":"info","message":"..."}]}`.
Messages are redacted and size-limited.

### `POST /api/v1/jobs/:id/cancel`

Queued jobs become `cancelled` immediately. Running jobs get
`cancelRequestedAt`; the worker that owns the job polls this field, terminates
the tool process, and records `cancelled`. The response is
`{"job": {...}, "changed": true}`. If the job already ended, `changed` is
`false` and the job is unchanged. Missing jobs return `404 JOB_NOT_FOUND`.

### `GET /api/v1/jobs/:id/artifacts/:name`

Downloads a retained artifact that is listed in `resultSummary.artifacts`.
Available for SBOM jobs. Missing or unlisted names return
`404 ARTIFACT_NOT_FOUND`.

## Findings

### `GET /api/v1/findings`

Query parameters:

- `status`: `open`, `confirmed`, `false_positive`, `accepted_risk`, `resolved`
- `severity`: `critical`, `high`, `medium`, `low`, `info`, `unknown`
- `tool`
- `asset` (exact match)
- `cve` (exact CVE ID, case-insensitive)
- `profileId`
- `jobId` (findings whose last observation was in this job)
- `limit` (1-200, default 50), `offset`

Returns `{"findings":[...]}` ordered by `lastSeenAt` descending.

Finding fields:

| Field | Meaning |
| --- | --- |
| `id` | Platform UUID |
| `fingerprint` | Stable SHA-256 used for deduplication |
| `correlationKey` | Grouping key for related findings; tools are not merged automatically |
| `tool`, `ruleId` | Source tool and rule/detector |
| `title`, `description` | Normalized text |
| `cwe`, `cve` | Normalized identifier arrays |
| `asset`, `file`, `line`, `endpoint` | Affected target and location when known |
| `severity`, `confidence` | Normalized values |
| `evidence` | Bounded, redacted structured object |
| `detectedAt` | Tool time or discovery time |
| `firstSeenAt`, `lastSeenAt` | Platform observation times |
| `remediation` | Tool guidance plus OWASP references |
| `verificationStatus` | `unverified`, `tool_verified`, `human_confirmed` |
| `status` | Triage state |
| `asvs` | Related ASVS 5.0 requirement IDs |
| `references` | Upstream, ASVS, and Cheat Sheet URLs |
| `scopeKey`, `profileId` | Scan scope that produced the latest observation |
| `firstJobId`, `lastJobId` | First and latest job that observed it |

### `GET /api/v1/findings/:id`

Returns `{"finding": {...}}` or `404 FINDING_NOT_FOUND`.

### `GET /api/v1/findings/:id/history`

Returns `{"history":[...]}` ordered oldest first. Each entry has `fromStatus`,
`toStatus`, `fromVerification`, `toVerification`, `actor`, `note`, and
`createdAt`.

### `PATCH /api/v1/findings/:id/status`

Request:

```json
{
  "status": "confirmed",
  "actor": "analyst@example.test",
  "note": "Reproduced on staging."
}
```

- `status` is required and must be a valid finding status.
- `actor` defaults to `api`; it must be 1-100 characters.
- `note` is optional except for `false_positive` and `accepted_risk`, where it
  is required. Maximum length is 2000.
- `confirmed` sets `verificationStatus` to `human_confirmed`.
- `false_positive` and `open` set `verificationStatus` to `unverified`.
- Repeating the same status and resulting verification returns `changed:false`
  and writes no history entry.

Response: `{"finding": {...}, "changed": true}`.

## Schedules

### `GET /api/v1/schedules`

Returns `{"schedules":[...]}`.

### `POST /api/v1/schedules`

Request:

```json
{
  "name": "nightly secrets",
  "profileId": "secrets-git",
  "target": "/absolute/path/to/repo",
  "intervalSeconds": 86400,
  "enabled": true
}
```

`intervalSeconds` must be an integer from 60 to 2592000 (30 days). `target` is
validated like a scan target. The first run is scheduled one interval after
creation. Returns `201 {"schedule": {...}}`.

If the schedule target becomes invalid later, the scheduler logs an error and
advances the schedule without a job. It does not disable the schedule.

### `DELETE /api/v1/schedules/:id`

Returns `204` with no body, or `404 SCHEDULE_NOT_FOUND`.

## Reports

### `GET /api/v1/reports/summary`

Query parameters: `since` and `until`, ISO dates or date-times. `until` defaults
to the current time. `since` must not be later than `until`.

The report counts findings whose `lastSeenAt` is inside the range, and jobs
whose `createdAt` is inside the range. Totals are grouped by severity, status,
tool, open severity, and job status.

Response:

```json
{
  "summary": {
    "since": "2026-01-01T00:00:00.000Z",
    "until": "2026-01-02T00:00:00.000Z",
    "totalFindings": 4,
    "bySeverity": {"critical": 1, "medium": 3},
    "byStatus": {"open": 4},
    "byTool": {"wazuh": 2, "falco": 2},
    "openBySeverity": {"critical": 1, "medium": 3},
    "totalJobs": 2,
    "jobsByStatus": {"succeeded": 2}
  }
}
```

The report is a period count, not an as-of snapshot. Findings resolved after
the period still count in that period; findings last seen before the period do
not. Jobs and finding history remain available for detailed investigation.
