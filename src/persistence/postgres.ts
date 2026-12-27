import crypto from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import type {
  Finding,
  FindingFilter,
  FindingHistoryEntry,
  FindingStatus,
  Job,
  JobFilter,
  JobLogEntry,
  JobResultSummary,
  JobStatus,
  ReportSummary,
  Schedule,
  TargetKind,
  VerificationStatus,
} from '../core/types.js';
import { isTerminalJobStatus } from '../core/types.js';
import {
  emptySummary,
  type CancelJobResult,
  type CreateJobInput,
  type CreateScheduleInput,
  type JobAttemptOutcome,
  type PlatformRepository,
  type ReportQuery,
  type SaveFindingInput,
  type SaveFindingResult,
  type UpdateFindingStatusInput,
  type UpdateFindingStatusResult,
} from './repository.js';

interface JobRow {
  id: string;
  profile_id: string;
  tool: string;
  target: string;
  target_kind: TargetKind;
  status: JobStatus;
  attempts: number;
  max_retries: number;
  timeout_ms: number;
  scheduled_at: Date;
  started_at: Date | null;
  finished_at: Date | null;
  cancel_requested_at: Date | null;
  error_code: string | null;
  error_message: string | null;
  dedupe_key: string;
  scope_key: string;
  options: Record<string, unknown> | string;
  auto_resolve: boolean;
  result_summary: JobResultSummary | string | null;
  source: Job['source'];
  requested_by: string;
  created_at: Date;
  updated_at: Date;
}

interface FindingRow {
  id: string;
  fingerprint: string;
  correlation_key: string;
  tool: string;
  rule_id: string;
  title: string;
  description: string;
  cwe: string[];
  cve: string[];
  asset: string;
  file: string | null;
  line: number | null;
  endpoint: string | null;
  severity: Finding['severity'];
  confidence: Finding['confidence'];
  evidence: Record<string, unknown> | string;
  detected_at: Date;
  first_seen_at: Date;
  last_seen_at: Date;
  remediation: string;
  verification_status: VerificationStatus;
  status: FindingStatus;
  asvs: string[];
  refs: string[];
  scope_key: string;
  profile_id: string;
  first_job_id: string;
  last_job_id: string;
  created_at: Date;
  updated_at: Date;
}

interface HistoryRow {
  id: number;
  finding_id: string;
  from_status: FindingStatus | null;
  to_status: FindingStatus;
  from_verification: VerificationStatus | null;
  to_verification: VerificationStatus;
  actor: string;
  note: string;
  created_at: Date;
}

interface ScheduleRow {
  id: string;
  name: string;
  profile_id: string;
  tool: string;
  target: string;
  target_kind: TargetKind;
  interval_seconds: number;
  enabled: boolean;
  next_run_at: Date;
  last_run_at: Date | null;
  last_job_id: string | null;
  created_at: Date;
  updated_at: Date;
}

function toIso(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function optionalIso(value: Date | string | null): string | null {
  return value === null ? null : toIso(value);
}

function parseJson<T>(value: unknown, fallback: T): T {
  if (typeof value === 'string') {
    try {
      return JSON.parse(value) as T;
    } catch {
      return fallback;
    }
  }
  if (value === null || value === undefined) {
    return fallback;
  }
  return value as T;
}

function mapJob(row: JobRow): Job {
  return {
    id: row.id,
    profileId: row.profile_id,
    tool: row.tool,
    target: row.target,
    targetKind: row.target_kind,
    status: row.status,
    attempts: row.attempts,
    maxRetries: row.max_retries,
    timeoutMs: row.timeout_ms,
    scheduledAt: toIso(row.scheduled_at),
    startedAt: optionalIso(row.started_at),
    finishedAt: optionalIso(row.finished_at),
    cancelRequestedAt: optionalIso(row.cancel_requested_at),
    errorCode: row.error_code,
    errorMessage: row.error_message,
    dedupeKey: row.dedupe_key,
    scopeKey: row.scope_key,
    options: parseJson<Record<string, unknown>>(row.options, {}),
    autoResolve: row.auto_resolve,
    resultSummary: parseJson<JobResultSummary | null>(row.result_summary, null),
    source: row.source,
    requestedBy: row.requested_by,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function mapFinding(row: FindingRow): Finding {
  return {
    id: row.id,
    fingerprint: row.fingerprint,
    correlationKey: row.correlation_key,
    tool: row.tool,
    ruleId: row.rule_id,
    title: row.title,
    description: row.description,
    cwe: row.cwe ?? [],
    cve: row.cve ?? [],
    asset: row.asset,
    file: row.file,
    line: row.line,
    endpoint: row.endpoint,
    severity: row.severity,
    confidence: row.confidence,
    evidence: parseJson<Record<string, unknown>>(row.evidence, {}),
    detectedAt: toIso(row.detected_at),
    firstSeenAt: toIso(row.first_seen_at),
    lastSeenAt: toIso(row.last_seen_at),
    remediation: row.remediation,
    verificationStatus: row.verification_status,
    status: row.status,
    asvs: row.asvs ?? [],
    references: row.refs ?? [],
    scopeKey: row.scope_key,
    profileId: row.profile_id,
    firstJobId: row.first_job_id,
    lastJobId: row.last_job_id,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function mapHistory(row: HistoryRow): FindingHistoryEntry {
  return {
    id: Number(row.id),
    findingId: row.finding_id,
    fromStatus: row.from_status,
    toStatus: row.to_status,
    fromVerification: row.from_verification,
    toVerification: row.to_verification,
    actor: row.actor,
    note: row.note,
    createdAt: toIso(row.created_at),
  };
}

function mapSchedule(row: ScheduleRow): Schedule {
  return {
    id: row.id,
    name: row.name,
    profileId: row.profile_id,
    tool: row.tool,
    target: row.target,
    targetKind: row.target_kind,
    intervalSeconds: row.interval_seconds,
    enabled: row.enabled,
    nextRunAt: toIso(row.next_run_at),
    lastRunAt: optionalIso(row.last_run_at),
    lastJobId: row.last_job_id,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function isUniqueViolation(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    (error as { code?: string }).code === '23505'
  );
}

function nextVerification(
  current: VerificationStatus,
  nextStatus: FindingStatus,
): VerificationStatus {
  if (nextStatus === 'confirmed') {
    return 'human_confirmed';
  }
  if (nextStatus === 'false_positive' || nextStatus === 'open') {
    return 'unverified';
  }
  return current;
}

export class PostgresRepository implements PlatformRepository {
  constructor(private readonly pool: Pool) {}

  async createJob(input: CreateJobInput): Promise<{ job: Job; created: boolean }> {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const active = await this.pool.query<JobRow>(
        `SELECT * FROM jobs WHERE dedupe_key = $1 AND status IN ('queued', 'running') ORDER BY created_at LIMIT 1`,
        [input.dedupeKey],
      );
      if (active.rows[0]) {
        return { job: mapJob(active.rows[0]), created: false };
      }
      const id = crypto.randomUUID();
      try {
        const inserted = await this.pool.query<JobRow>(
          `INSERT INTO jobs (
             id, profile_id, tool, target, target_kind, status, attempts, max_retries, timeout_ms,
             scheduled_at, dedupe_key, scope_key, options, auto_resolve, source, requested_by,
             created_at, updated_at
           ) VALUES ($1,$2,$3,$4,$5,'queued',0,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14,$15,$15)
           RETURNING *`,
          [
            id,
            input.profileId,
            input.tool,
            input.target,
            input.targetKind,
            input.maxRetries,
            input.timeoutMs,
            input.scheduledAt,
            input.dedupeKey,
            input.scopeKey,
            JSON.stringify(input.options),
            input.autoResolve,
            input.source,
            input.requestedBy,
            input.now,
          ],
        );
        const row = inserted.rows[0];
        if (row) {
          return { job: mapJob(row), created: true };
        }
      } catch (error) {
        if (!isUniqueViolation(error)) {
          throw error;
        }
      }
    }
    throw new Error('Could not create job after repeated deduplication conflicts');
  }

  async getJob(id: string): Promise<Job | null> {
    if (!isUuid(id)) {
      return null;
    }
    const result = await this.pool.query<JobRow>('SELECT * FROM jobs WHERE id = $1', [id]);
    return result.rows[0] ? mapJob(result.rows[0]) : null;
  }

  async listJobs(filter: JobFilter): Promise<Job[]> {
    const where: string[] = [];
    const params: unknown[] = [];
    if (filter.status) {
      params.push(filter.status);
      where.push(`status = $${params.length}`);
    }
    if (filter.profileId) {
      params.push(filter.profileId);
      where.push(`profile_id = $${params.length}`);
    }
    const limit = Math.min(Math.max(filter.limit ?? 50, 1), 200);
    const offset = Math.max(filter.offset ?? 0, 0);
    params.push(limit);
    const limitParam = `$${params.length}`;
    params.push(offset);
    const offsetParam = `$${params.length}`;
    const result = await this.pool.query<JobRow>(
      `SELECT * FROM jobs ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
       ORDER BY created_at DESC, id DESC LIMIT ${limitParam} OFFSET ${offsetParam}`,
      params,
    );
    return result.rows.map(mapJob);
  }

  async claimNextJob(now: Date): Promise<Job | null> {
    const result = await this.pool.query<JobRow>(
      `WITH next_job AS (
         SELECT id FROM jobs
         WHERE status = 'queued' AND scheduled_at <= $1
         ORDER BY scheduled_at, created_at, id
         LIMIT 1
         FOR UPDATE SKIP LOCKED
       )
       UPDATE jobs SET
         status = 'running',
         attempts = jobs.attempts + 1,
         started_at = $1,
         finished_at = NULL,
         error_code = NULL,
         error_message = NULL,
         heartbeat_at = $1,
         updated_at = $1
       FROM next_job
       WHERE jobs.id = next_job.id
       RETURNING jobs.*`,
      [now],
    );
    return result.rows[0] ? mapJob(result.rows[0]) : null;
  }

  async heartbeatJob(jobId: string, now: Date): Promise<void> {
    if (!isUuid(jobId)) {
      return;
    }
    await this.pool.query(
      `UPDATE jobs SET heartbeat_at = $2 WHERE id = $1 AND status = 'running'`,
      [jobId, now],
    );
  }

  async recoverStaleJobs(now: Date, staleAfterMs: number): Promise<number> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const cutoff = new Date(now.getTime() - staleAfterMs);
      const selected = await client.query<JobRow>(
        `SELECT * FROM jobs
         WHERE status = 'running'
           AND COALESCE(heartbeat_at, started_at, updated_at) < $1
         ORDER BY COALESCE(heartbeat_at, started_at, updated_at), id
         LIMIT 100
         FOR UPDATE SKIP LOCKED`,
        [cutoff],
      );
      const nowIso = now.toISOString();
      for (const row of selected.rows) {
        const job = mapJob(row);
        let status: JobStatus;
        let errorCode: string;
        let errorMessage: string;
        let logMessage: string;
        if (job.cancelRequestedAt) {
          status = 'cancelled';
          errorCode = 'CANCELLED';
          errorMessage = 'Cancelled after worker loss';
          logMessage = 'Worker heartbeat expired; job marked cancelled';
        } else if (job.attempts >= job.maxRetries + 1) {
          status = 'failed';
          errorCode = 'WORKER_LOST';
          errorMessage = 'Worker heartbeat expired during the final attempt';
          logMessage = 'Worker heartbeat expired during the final attempt; job failed';
        } else {
          status = 'queued';
          errorCode = 'WORKER_LOST';
          errorMessage = 'Worker heartbeat expired; job queued for retry';
          logMessage = 'Worker heartbeat expired; job queued for retry';
        }
        const isQueued = status === 'queued';
        await client.query(
          `UPDATE jobs SET
             status = $2,
             scheduled_at = $3,
             started_at = $4,
             finished_at = $5,
             error_code = $6,
             error_message = $7,
             heartbeat_at = NULL,
             result_summary = NULL,
             updated_at = $8
           WHERE id = $1`,
          [
            job.id,
            status,
            isQueued ? nowIso : job.scheduledAt,
            isQueued ? null : job.startedAt,
            isQueued ? null : nowIso,
            errorCode,
            errorMessage,
            now,
          ],
        );
        await client.query(
          `INSERT INTO job_logs (job_id, ts, level, message) VALUES ($1, $2, 'warn', $3)`,
          [job.id, now, logMessage],
        );
      }
      await client.query('COMMIT');
      return selected.rows.length;
    } catch (error) {
      await safeRollback(client);
      throw error;
    } finally {
      client.release();
    }
  }

  async finishJobAttempt(jobId: string, outcome: JobAttemptOutcome): Promise<Job> {
    if (!isUuid(jobId)) {
      throw new Error(`Job not found: ${jobId}`);
    }
    let result;
    if (outcome.status === 'queued') {
      result = await this.pool.query<JobRow>(
        `UPDATE jobs SET
           status = 'queued',
           scheduled_at = $2,
           started_at = NULL,
           finished_at = NULL,
           error_code = $3,
           error_message = $4,
           result_summary = NULL,
           heartbeat_at = NULL,
           updated_at = $5
         WHERE id = $1 AND status = 'running' AND attempts = $6 RETURNING *`,
        [
          jobId,
          outcome.retryAt ?? outcome.now,
          outcome.errorCode ?? null,
          outcome.errorMessage ?? null,
          outcome.now,
          outcome.attempts,
        ],
      );
    } else {
      result = await this.pool.query<JobRow>(
        `UPDATE jobs SET
           status = $2,
           finished_at = $3,
           error_code = $4,
           error_message = $5,
           result_summary = $6::jsonb,
           heartbeat_at = NULL,
           updated_at = $3
         WHERE id = $1 AND status = 'running' AND attempts = $7 RETURNING *`,
        [
          jobId,
          outcome.status,
          outcome.now,
          outcome.errorCode ?? null,
          outcome.errorMessage ?? null,
          outcome.resultSummary ? JSON.stringify(outcome.resultSummary) : null,
          outcome.attempts,
        ],
      );
    }
    const row = result.rows[0];
    if (!row) {
      throw new Error(`Job ${jobId} attempt ${outcome.attempts} is no longer the active attempt`);
    }
    return mapJob(row);
  }

  async requestCancel(jobId: string, now: Date): Promise<CancelJobResult | null> {
    if (!isUuid(jobId)) {
      return null;
    }
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const selected = await client.query<JobRow>('SELECT * FROM jobs WHERE id = $1 FOR UPDATE', [jobId]);
      const job = selected.rows[0];
      if (!job) {
        await client.query('ROLLBACK');
        return null;
      }
      if (isTerminalJobStatus(job.status)) {
        await client.query('COMMIT');
        return { job: mapJob(job), changed: false };
      }
      const cancelRequestedAt = job.cancel_requested_at ?? now;
      let changed = false;
      if (!job.cancel_requested_at) {
        changed = true;
      }
      let status = job.status;
      let finishedAt = job.finished_at;
      let errorCode = job.error_code;
      let errorMessage = job.error_message;
      if (job.status === 'queued') {
        status = 'cancelled';
        finishedAt = now;
        errorCode = 'CANCELLED';
        errorMessage = 'Cancelled by operator';
        changed = true;
      }
      if (!changed) {
        await client.query('COMMIT');
        return { job: mapJob(job), changed: false };
      }
      const updated = await client.query<JobRow>(
        `UPDATE jobs SET
           status = $2, cancel_requested_at = $3, finished_at = $4,
           error_code = $5, error_message = $6, updated_at = $7,
           heartbeat_at = CASE WHEN $2 = 'running' THEN heartbeat_at ELSE NULL END
         WHERE id = $1 RETURNING *`,
        [jobId, status, cancelRequestedAt, finishedAt, errorCode, errorMessage, now],
      );
      await client.query('COMMIT');
      const row = updated.rows[0];
      if (!row) {
        throw new Error('Cancel update returned no row');
      }
      return { job: mapJob(row), changed: true };
    } catch (error) {
      await safeRollback(client);
      throw error;
    } finally {
      client.release();
    }
  }

  async appendJobLog(
    jobId: string,
    level: JobLogEntry['level'],
    message: string,
    ts: Date,
  ): Promise<void> {
    await this.pool.query(
      'INSERT INTO job_logs (job_id, ts, level, message) VALUES ($1, $2, $3, $4)',
      [jobId, ts, level, message],
    );
  }

  async listJobLogs(jobId: string): Promise<JobLogEntry[]> {
    if (!isUuid(jobId)) {
      return [];
    }
    const result = await this.pool.query<{
      id: string | number;
      job_id: string;
      ts: Date;
      level: JobLogEntry['level'];
      message: string;
    }>('SELECT id, job_id, ts, level, message FROM job_logs WHERE job_id = $1 ORDER BY id', [jobId]);
    return result.rows.map((row) => ({
      id: Number(row.id),
      jobId: row.job_id,
      ts: toIso(row.ts),
      level: row.level,
      message: row.message,
    }));
  }

  async saveFinding(input: SaveFindingInput): Promise<SaveFindingResult> {
    const incoming = input.finding;
    const nowIso = input.now.toISOString();
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const inserted = await client.query<FindingRow>(
        `INSERT INTO findings (
           id, fingerprint, correlation_key, tool, rule_id, title, description, cwe, cve,
           asset, file, line, endpoint, severity, confidence, evidence, detected_at,
           first_seen_at, last_seen_at, remediation, verification_status, status, asvs,
           refs, scope_key, profile_id, first_job_id, last_job_id, created_at, updated_at
         ) VALUES (
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::jsonb,$17,
           $18,$18,$19,$20,'open',$21,$22,$23,$24,$25,$25,$18,$18
         )
         ON CONFLICT (fingerprint) DO NOTHING
         RETURNING *`,
        [
          crypto.randomUUID(),
          incoming.fingerprint,
          incoming.correlationKey,
          incoming.tool,
          incoming.ruleId,
          incoming.title,
          incoming.description,
          incoming.cwe,
          incoming.cve,
          incoming.asset,
          incoming.file,
          incoming.line,
          incoming.endpoint,
          incoming.severity,
          incoming.confidence,
          JSON.stringify(incoming.evidence),
          incoming.detectedAt,
          nowIso,
          incoming.remediation,
          incoming.verificationStatus,
          incoming.asvs,
          incoming.references,
          incoming.scopeKey,
          incoming.profileId,
          incoming.firstJobId,
        ],
      );
      const createdRow = inserted.rows[0];
      if (createdRow) {
        const created = mapFinding(createdRow);
        await insertHistory(client, created.id, null, 'open', null, created.verificationStatus, 'system', 'First observed', nowIso);
        await client.query('COMMIT');
        return { finding: created, created: true, reopened: false };
      }

      const selected = await client.query<FindingRow>(
        'SELECT * FROM findings WHERE fingerprint = $1 FOR UPDATE',
        [incoming.fingerprint],
      );
      const existingRow = selected.rows[0];
      if (!existingRow) {
        throw new Error('Finding disappeared during upsert');
      }
      const existing = mapFinding(existingRow);
      const previousStatus = existing.status;
      const previousVerification = existing.verificationStatus;
      const reopened = previousStatus === 'resolved';
      let nextStatus: FindingStatus = previousStatus;
      let nextVerificationStatus: VerificationStatus = previousVerification;

      if (reopened) {
        nextStatus = 'open';
        nextVerificationStatus = incoming.verificationStatus;
      } else if (
        previousVerification !== 'human_confirmed' &&
        incoming.verificationStatus === 'tool_verified'
      ) {
        nextVerificationStatus = 'tool_verified';
      }

      const updated = await client.query<FindingRow>(
        `UPDATE findings SET
           correlation_key = $23, title = $2, description = $3, cwe = $4, cve = $5, asset = $6, file = $7, line = $8,
           endpoint = $9, severity = $10, confidence = $11, evidence = $12::jsonb,
           detected_at = $13, last_seen_at = $14, remediation = $15,
           verification_status = $16, status = $17, asvs = $18, refs = $19,
           scope_key = $20, profile_id = $21, last_job_id = $22, updated_at = $14
         WHERE id = $1 RETURNING *`,
        [
          existing.id,
          incoming.title,
          incoming.description,
          incoming.cwe,
          incoming.cve,
          incoming.asset,
          incoming.file,
          incoming.line,
          incoming.endpoint,
          incoming.severity,
          incoming.confidence,
          JSON.stringify(incoming.evidence),
          incoming.detectedAt,
          nowIso,
          incoming.remediation,
          nextVerificationStatus,
          nextStatus,
          incoming.asvs,
          incoming.references,
          incoming.scopeKey,
          incoming.profileId,
          incoming.lastJobId,
          incoming.correlationKey,
        ],
      );
      const updatedRow = updated.rows[0];
      if (!updatedRow) {
        throw new Error('Finding update returned no row');
      }
      if (reopened || previousStatus !== nextStatus || previousVerification !== nextVerificationStatus) {
        await insertHistory(
          client,
          existing.id,
          previousStatus,
          nextStatus,
          previousVerification,
          nextVerificationStatus,
          'system',
          reopened ? `Reappeared in job ${incoming.lastJobId}` : 'Re-observed with updated evidence',
          nowIso,
        );
      }
      await client.query('COMMIT');
      return { finding: mapFinding(updatedRow), created: false, reopened };
    } catch (error) {
      await safeRollback(client);
      throw error;
    } finally {
      client.release();
    }
  }

  async getFinding(id: string): Promise<Finding | null> {
    if (!isUuid(id)) {
      return null;
    }
    const result = await this.pool.query<FindingRow>('SELECT * FROM findings WHERE id = $1', [id]);
    return result.rows[0] ? mapFinding(result.rows[0]) : null;
  }

  async getFindingByFingerprint(fingerprint: string): Promise<Finding | null> {
    const result = await this.pool.query<FindingRow>('SELECT * FROM findings WHERE fingerprint = $1', [fingerprint]);
    return result.rows[0] ? mapFinding(result.rows[0]) : null;
  }

  async listFindings(filter: FindingFilter): Promise<Finding[]> {
    const where: string[] = [];
    const params: unknown[] = [];
    if (filter.status) {
      params.push(filter.status);
      where.push(`status = $${params.length}`);
    }
    if (filter.severity) {
      params.push(filter.severity);
      where.push(`severity = $${params.length}`);
    }
    if (filter.tool) {
      params.push(filter.tool);
      where.push(`tool = $${params.length}`);
    }
    if (filter.asset) {
      params.push(filter.asset);
      where.push(`asset = $${params.length}`);
    }
    if (filter.cve) {
      params.push(filter.cve.toUpperCase());
      where.push(`$${params.length} = ANY(cve)`);
    }
    if (filter.profileId) {
      params.push(filter.profileId);
      where.push(`profile_id = $${params.length}`);
    }
    if (filter.scopeKey) {
      params.push(filter.scopeKey);
      where.push(`scope_key = $${params.length}`);
    }
    if (filter.jobId) {
      if (!isUuid(filter.jobId)) {
        return [];
      }
      params.push(filter.jobId);
      where.push(`last_job_id = $${params.length}`);
    }
    const limit = Math.min(Math.max(filter.limit ?? 50, 1), 200);
    const offset = Math.max(filter.offset ?? 0, 0);
    params.push(limit);
    const limitParam = `$${params.length}`;
    params.push(offset);
    const offsetParam = `$${params.length}`;
    const result = await this.pool.query<FindingRow>(
      `SELECT * FROM findings ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
       ORDER BY last_seen_at DESC, created_at DESC, id ASC LIMIT ${limitParam} OFFSET ${offsetParam}`,
      params,
    );
    return result.rows.map(mapFinding);
  }

  async updateFindingStatus(
    input: UpdateFindingStatusInput,
  ): Promise<UpdateFindingStatusResult | null> {
    if (!isUuid(input.findingId)) {
      return null;
    }
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const selected = await client.query<FindingRow>('SELECT * FROM findings WHERE id = $1 FOR UPDATE', [input.findingId]);
      const row = selected.rows[0];
      if (!row) {
        await client.query('ROLLBACK');
        return null;
      }
      const existing = mapFinding(row);
      const fromStatus = existing.status;
      const fromVerification = existing.verificationStatus;
      const toVerification = nextVerification(fromVerification, input.status);
      if (fromStatus === input.status && fromVerification === toVerification) {
        await client.query('COMMIT');
        return { finding: existing, changed: false };
      }
      const nowIso = input.now.toISOString();
      const updated = await client.query<FindingRow>(
        `UPDATE findings SET status = $2, verification_status = $3, updated_at = $4
         WHERE id = $1 RETURNING *`,
        [input.findingId, input.status, toVerification, nowIso],
      );
      const updatedRow = updated.rows[0];
      if (!updatedRow) {
        throw new Error('Finding status update returned no row');
      }
      await insertHistory(
        client,
        input.findingId,
        fromStatus,
        input.status,
        fromVerification,
        toVerification,
        input.actor,
        input.note,
        nowIso,
      );
      await client.query('COMMIT');
      return { finding: mapFinding(updatedRow), changed: true };
    } catch (error) {
      await safeRollback(client);
      throw error;
    } finally {
      client.release();
    }
  }

  async getFindingHistory(findingId: string): Promise<FindingHistoryEntry[]> {
    if (!isUuid(findingId)) {
      return [];
    }
    const result = await this.pool.query<HistoryRow>(
      'SELECT * FROM finding_history WHERE finding_id = $1 ORDER BY id',
      [findingId],
    );
    return result.rows.map(mapHistory);
  }

  async resolveMissingFindings(scopeKey: string, jobId: string, now: Date): Promise<Finding[]> {
    const nowIso = now.toISOString();
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const selected = await client.query<FindingRow>(
        `SELECT * FROM findings
         WHERE scope_key = $1 AND last_job_id <> $2 AND status IN ('open', 'confirmed')
         FOR UPDATE`,
        [scopeKey, jobId],
      );
      const resolved: Finding[] = [];
      for (const row of selected.rows) {
        const existing = mapFinding(row);
        const updated = await client.query<FindingRow>(
          `UPDATE findings SET status = 'resolved', updated_at = $2 WHERE id = $1 RETURNING *`,
          [existing.id, nowIso],
        );
        const updatedRow = updated.rows[0];
        if (!updatedRow) {
          continue;
        }
        await insertHistory(
          client,
          existing.id,
          existing.status,
          'resolved',
          existing.verificationStatus,
          existing.verificationStatus,
          'system',
          `Not reported by successful scan job ${jobId}`,
          nowIso,
        );
        resolved.push(mapFinding(updatedRow));
      }
      await client.query('COMMIT');
      return resolved;
    } catch (error) {
      await safeRollback(client);
      throw error;
    } finally {
      client.release();
    }
  }

  async createSchedule(input: CreateScheduleInput): Promise<Schedule> {
    const nowIso = input.now.toISOString();
    const id = crypto.randomUUID();
    const result = await this.pool.query<ScheduleRow>(
      `INSERT INTO schedules (
         id, name, profile_id, tool, target, target_kind, interval_seconds, enabled,
         next_run_at, created_at, updated_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10)
       RETURNING *`,
      [
        id,
        input.name,
        input.profileId,
        input.tool,
        input.target,
        input.targetKind,
        input.intervalSeconds,
        input.enabled,
        input.nextRunAt,
        nowIso,
      ],
    );
    const row = result.rows[0];
    if (!row) {
      throw new Error('Schedule insert returned no row');
    }
    return mapSchedule(row);
  }

  async getSchedule(id: string): Promise<Schedule | null> {
    if (!isUuid(id)) {
      return null;
    }
    const result = await this.pool.query<ScheduleRow>('SELECT * FROM schedules WHERE id = $1', [id]);
    return result.rows[0] ? mapSchedule(result.rows[0]) : null;
  }

  async listSchedules(): Promise<Schedule[]> {
    const result = await this.pool.query<ScheduleRow>('SELECT * FROM schedules ORDER BY created_at, id');
    return result.rows.map(mapSchedule);
  }

  async deleteSchedule(id: string): Promise<boolean> {
    if (!isUuid(id)) {
      return false;
    }
    const result = await this.pool.query('DELETE FROM schedules WHERE id = $1', [id]);
    return result.rowCount === 1;
  }

  async listDueSchedules(now: Date, limit: number): Promise<Schedule[]> {
    const result = await this.pool.query<ScheduleRow>(
      `SELECT * FROM schedules
       WHERE enabled = true AND next_run_at <= $1
       ORDER BY next_run_at, id LIMIT $2`,
      [now, Math.min(Math.max(limit, 1), 1000)],
    );
    return result.rows.map(mapSchedule);
  }

  async advanceSchedule(
    id: string,
    now: Date,
    nextRunAt: Date,
    lastJobId: string | null,
  ): Promise<boolean> {
    const result = await this.pool.query(
      `UPDATE schedules SET
         last_run_at = $2,
         next_run_at = $3,
         last_job_id = COALESCE($4, last_job_id),
         updated_at = $2
       WHERE id = $1 AND enabled = true AND next_run_at <= $2`,
      [id, now, nextRunAt, lastJobId],
    );
    return result.rowCount === 1;
  }

  async reportSummary(query: ReportQuery): Promise<ReportSummary> {
    const summary = emptySummary(query.until);
    summary.since = query.since ? query.since.toISOString() : null;
    const findWhere = ['last_seen_at <= $1'];
    const findParams: unknown[] = [query.until];
    if (query.since) {
      findParams.push(query.since);
      findWhere.push(`last_seen_at >= $${findParams.length}`);
    }
    const fw = findWhere.join(' AND ');
    const [bySeverity, byStatus, byTool, openBySeverity] = await Promise.all([
      this.pool.query<{ severity: string; count: number }>(
        `SELECT severity, count(*)::int AS count FROM findings WHERE ${fw} GROUP BY severity`,
        findParams,
      ),
      this.pool.query<{ status: string; count: number }>(
        `SELECT status, count(*)::int AS count FROM findings WHERE ${fw} GROUP BY status`,
        findParams,
      ),
      this.pool.query<{ tool: string; count: number }>(
        `SELECT tool, count(*)::int AS count FROM findings WHERE ${fw} GROUP BY tool`,
        findParams,
      ),
      this.pool.query<{ severity: string; count: number }>(
        `SELECT severity, count(*)::int AS count FROM findings WHERE ${fw} AND status = 'open' GROUP BY severity`,
        findParams,
      ),
    ]);
    const jobWhere = ['created_at <= $1'];
    const jobParams: unknown[] = [query.until];
    if (query.since) {
      jobParams.push(query.since);
      jobWhere.push(`created_at >= $${jobParams.length}`);
    }
    const jobsByStatus = await this.pool.query<{ status: string; count: number }>(
      `SELECT status, count(*)::int AS count FROM jobs WHERE ${jobWhere.join(' AND ')} GROUP BY status`,
      jobParams,
    );

    for (const row of bySeverity.rows) {
      summary.bySeverity[row.severity] = Number(row.count);
      summary.totalFindings += Number(row.count);
    }
    for (const row of byStatus.rows) {
      summary.byStatus[row.status] = Number(row.count);
    }
    for (const row of byTool.rows) {
      summary.byTool[row.tool] = Number(row.count);
    }
    for (const row of openBySeverity.rows) {
      summary.openBySeverity[row.severity] = Number(row.count);
    }
    for (const row of jobsByStatus.rows) {
      summary.jobsByStatus[row.status] = Number(row.count);
      summary.totalJobs += Number(row.count);
    }
    return summary;
  }

  async ping(): Promise<void> {
    await this.pool.query('SELECT 1');
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}

async function insertHistory(
  client: PoolClient,
  findingId: string,
  fromStatus: FindingStatus | null,
  toStatus: FindingStatus,
  fromVerification: VerificationStatus | null,
  toVerification: VerificationStatus,
  actor: string,
  note: string,
  createdAt: string,
): Promise<void> {
  await client.query(
    `INSERT INTO finding_history (
       finding_id, from_status, to_status, from_verification, to_verification, actor, note, created_at
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [findingId, fromStatus, toStatus, fromVerification, toVerification, actor, note, createdAt],
  );
}

async function safeRollback(client: PoolClient): Promise<void> {
  try {
    await client.query('ROLLBACK');
  } catch {
    // The connection may already be unusable. The original error is rethrown.
  }
}

export function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}
