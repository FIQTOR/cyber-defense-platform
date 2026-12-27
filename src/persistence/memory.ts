import crypto from 'node:crypto';
import type {
  Finding,
  FindingFilter,
  FindingHistoryEntry,
  FindingStatus,
  Job,
  JobFilter,
  JobLogEntry,
  ReportSummary,
  Schedule,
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

function clone<T>(value: T): T {
  return structuredClone(value);
}

function iso(date: Date): string {
  return date.toISOString();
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

export class MemoryRepository implements PlatformRepository {
  private readonly jobs = new Map<string, Job>();
  private readonly logs: JobLogEntry[] = [];
  private readonly findings = new Map<string, Finding>();
  private readonly findingHistory: FindingHistoryEntry[] = [];
  private readonly schedules = new Map<string, Schedule>();
  private readonly heartbeats = new Map<string, string>();
  private logSequence = 0;
  private historySequence = 0;

  async createJob(input: CreateJobInput): Promise<{ job: Job; created: boolean }> {
    const existing = [...this.jobs.values()].find(
      (job) =>
        job.dedupeKey === input.dedupeKey &&
        (job.status === 'queued' || job.status === 'running'),
    );
    if (existing) {
      return { job: clone(existing), created: false };
    }
    const now = iso(input.now);
    const job: Job = {
      id: crypto.randomUUID(),
      profileId: input.profileId,
      tool: input.tool,
      target: input.target,
      targetKind: input.targetKind,
      status: 'queued',
      attempts: 0,
      maxRetries: input.maxRetries,
      timeoutMs: input.timeoutMs,
      scheduledAt: iso(input.scheduledAt),
      startedAt: null,
      finishedAt: null,
      cancelRequestedAt: null,
      errorCode: null,
      errorMessage: null,
      dedupeKey: input.dedupeKey,
      scopeKey: input.scopeKey,
      options: clone(input.options),
      autoResolve: input.autoResolve,
      resultSummary: null,
      source: input.source,
      requestedBy: input.requestedBy,
      createdAt: now,
      updatedAt: now,
    };
    this.jobs.set(job.id, job);
    return { job: clone(job), created: true };
  }

  async getJob(id: string): Promise<Job | null> {
    const job = this.jobs.get(id);
    return job ? clone(job) : null;
  }

  async listJobs(filter: JobFilter): Promise<Job[]> {
    const limit = Math.min(Math.max(filter.limit ?? 50, 1), 200);
    const offset = Math.max(filter.offset ?? 0, 0);
    return [...this.jobs.values()]
      .filter((job) => (filter.status ? job.status === filter.status : true))
      .filter((job) => (filter.profileId ? job.profileId === filter.profileId : true))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt) || b.id.localeCompare(a.id))
      .slice(offset, offset + limit)
      .map(clone);
  }

  async claimNextJob(now: Date): Promise<Job | null> {
    const due = [...this.jobs.values()]
      .filter((job) => job.status === 'queued' && job.scheduledAt <= iso(now))
      .sort(
        (a, b) =>
          a.scheduledAt.localeCompare(b.scheduledAt) ||
          a.createdAt.localeCompare(b.createdAt) ||
          a.id.localeCompare(b.id),
      );
    const job = due[0];
    if (!job) {
      return null;
    }
    const nowIso = iso(now);
    job.status = 'running';
    job.attempts += 1;
    job.startedAt = nowIso;
    job.finishedAt = null;
    job.errorCode = null;
    job.errorMessage = null;
    job.updatedAt = nowIso;
    this.heartbeats.set(job.id, nowIso);
    return clone(job);
  }

  async heartbeatJob(jobId: string, now: Date): Promise<void> {
    const job = this.jobs.get(jobId);
    if (job?.status === 'running') {
      this.heartbeats.set(jobId, iso(now));
    }
  }

  async recoverStaleJobs(now: Date, staleAfterMs: number): Promise<number> {
    const nowIso = iso(now);
    const cutoff = now.getTime() - staleAfterMs;
    let recovered = 0;
    for (const job of this.jobs.values()) {
      if (job.status !== 'running') {
        continue;
      }
      const heartbeat = this.heartbeats.get(job.id) ?? job.startedAt ?? job.updatedAt;
      if (Date.parse(heartbeat) >= cutoff) {
        continue;
      }
      let logMessage: string;
      if (job.cancelRequestedAt) {
        job.status = 'cancelled';
        job.finishedAt = nowIso;
        job.errorCode = 'CANCELLED';
        job.errorMessage = 'Cancelled after worker loss';
        logMessage = 'Worker heartbeat expired; job marked cancelled';
      } else if (job.attempts >= job.maxRetries + 1) {
        job.status = 'failed';
        job.finishedAt = nowIso;
        job.errorCode = 'WORKER_LOST';
        job.errorMessage = 'Worker heartbeat expired during the final attempt';
        logMessage = 'Worker heartbeat expired during the final attempt; job failed';
      } else {
        job.status = 'queued';
        job.scheduledAt = nowIso;
        job.startedAt = null;
        job.finishedAt = null;
        job.errorCode = 'WORKER_LOST';
        job.errorMessage = 'Worker heartbeat expired; job queued for retry';
        job.resultSummary = null;
        logMessage = 'Worker heartbeat expired; job queued for retry';
      }
      job.updatedAt = nowIso;
      this.heartbeats.delete(job.id);
      this.logSequence += 1;
      this.logs.push({ id: this.logSequence, jobId: job.id, ts: nowIso, level: 'warn', message: logMessage });
      recovered += 1;
    }
    return recovered;
  }

  async finishJobAttempt(jobId: string, outcome: JobAttemptOutcome): Promise<Job> {
    const job = this.jobs.get(jobId);
    if (!job) {
      throw new Error(`Job not found: ${jobId}`);
    }
    if (job.status !== 'running' || job.attempts !== outcome.attempts) {
      throw new Error(`Job ${jobId} attempt ${outcome.attempts} is no longer the active attempt`);
    }
    const now = iso(outcome.now);
    this.heartbeats.delete(jobId);
    job.updatedAt = now;
    job.errorCode = outcome.errorCode ?? null;
    job.errorMessage = outcome.errorMessage ?? null;
    if (outcome.status === 'queued') {
      job.status = 'queued';
      job.scheduledAt = iso(outcome.retryAt ?? outcome.now);
      job.startedAt = null;
      job.finishedAt = null;
      job.resultSummary = null;
      return clone(job);
    }
    job.status = outcome.status;
    job.finishedAt = now;
    if (outcome.status === 'succeeded') {
      job.resultSummary = outcome.resultSummary ? clone(outcome.resultSummary) : null;
    }
    return clone(job);
  }

  async requestCancel(jobId: string, now: Date): Promise<CancelJobResult | null> {
    const job = this.jobs.get(jobId);
    if (!job) {
      return null;
    }
    if (isTerminalJobStatus(job.status)) {
      return { job: clone(job), changed: false };
    }
    const nowIso = iso(now);
    let changed = false;
    if (!job.cancelRequestedAt) {
      job.cancelRequestedAt = nowIso;
      changed = true;
    }
    if (job.status === 'queued') {
      job.status = 'cancelled';
      job.finishedAt = nowIso;
      job.errorCode = 'CANCELLED';
      job.errorMessage = 'Cancelled by operator';
      this.heartbeats.delete(jobId);
      changed = true;
    }
    job.updatedAt = nowIso;
    return { job: clone(job), changed };
  }

  async appendJobLog(
    jobId: string,
    level: JobLogEntry['level'],
    message: string,
    ts: Date,
  ): Promise<void> {
    this.logSequence += 1;
    this.logs.push({ id: this.logSequence, jobId, ts: iso(ts), level, message });
  }

  async listJobLogs(jobId: string): Promise<JobLogEntry[]> {
    return this.logs.filter((entry) => entry.jobId === jobId).map(clone);
  }

  async saveFinding(input: SaveFindingInput): Promise<SaveFindingResult> {
    const incoming = input.finding;
    const nowIso = iso(input.now);
    const existing = [...this.findings.values()].find(
      (finding) => finding.fingerprint === incoming.fingerprint,
    );

    if (!existing) {
      const created: Finding = {
        ...clone(incoming),
        id: crypto.randomUUID(),
        firstSeenAt: nowIso,
        lastSeenAt: nowIso,
        status: 'open',
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      this.findings.set(created.id, created);
      this.recordHistory(created.id, null, 'open', null, created.verificationStatus, 'system', 'First observed', nowIso);
      return { finding: clone(created), created: true, reopened: false };
    }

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

    const updated: Finding = {
      ...existing,
      correlationKey: incoming.correlationKey,
      title: incoming.title,
      description: incoming.description,
      cwe: [...incoming.cwe],
      cve: [...incoming.cve],
      asset: incoming.asset,
      file: incoming.file,
      line: incoming.line,
      endpoint: incoming.endpoint,
      severity: incoming.severity,
      confidence: incoming.confidence,
      evidence: clone(incoming.evidence),
      detectedAt: incoming.detectedAt,
      lastSeenAt: nowIso,
      remediation: incoming.remediation,
      verificationStatus: nextVerificationStatus,
      status: nextStatus,
      asvs: [...incoming.asvs],
      references: [...incoming.references],
      scopeKey: incoming.scopeKey,
      profileId: incoming.profileId,
      lastJobId: incoming.lastJobId,
      updatedAt: nowIso,
    };
    this.findings.set(existing.id, updated);
    if (reopened || previousVerification !== nextVerificationStatus || previousStatus !== nextStatus) {
      this.recordHistory(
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
    return { finding: clone(updated), created: false, reopened };
  }

  async getFinding(id: string): Promise<Finding | null> {
    const finding = this.findings.get(id);
    return finding ? clone(finding) : null;
  }

  async getFindingByFingerprint(fingerprint: string): Promise<Finding | null> {
    const finding = [...this.findings.values()].find((item) => item.fingerprint === fingerprint);
    return finding ? clone(finding) : null;
  }

  async listFindings(filter: FindingFilter): Promise<Finding[]> {
    const limit = Math.min(Math.max(filter.limit ?? 50, 1), 200);
    const offset = Math.max(filter.offset ?? 0, 0);
    return [...this.findings.values()]
      .filter((finding) => (filter.status ? finding.status === filter.status : true))
      .filter((finding) => (filter.severity ? finding.severity === filter.severity : true))
      .filter((finding) => (filter.tool ? finding.tool === filter.tool : true))
      .filter((finding) => (filter.asset ? finding.asset === filter.asset : true))
      .filter((finding) => (filter.cve ? finding.cve.includes(filter.cve.toUpperCase()) : true))
      .filter((finding) => (filter.profileId ? finding.profileId === filter.profileId : true))
      .filter((finding) => (filter.scopeKey ? finding.scopeKey === filter.scopeKey : true))
      .filter((finding) => (filter.jobId ? finding.lastJobId === filter.jobId : true))
      .sort(
        (a, b) =>
          b.lastSeenAt.localeCompare(a.lastSeenAt) ||
          b.createdAt.localeCompare(a.createdAt) ||
          a.id.localeCompare(b.id),
      )
      .slice(offset, offset + limit)
      .map(clone);
  }

  async updateFindingStatus(
    input: UpdateFindingStatusInput,
  ): Promise<UpdateFindingStatusResult | null> {
    const finding = this.findings.get(input.findingId);
    if (!finding) {
      return null;
    }
    const nowIso = iso(input.now);
    const fromStatus = finding.status;
    const fromVerification = finding.verificationStatus;
    const toVerification = nextVerification(fromVerification, input.status);
    if (fromStatus === input.status && fromVerification === toVerification) {
      return { finding: clone(finding), changed: false };
    }
    finding.status = input.status;
    finding.verificationStatus = toVerification;
    finding.updatedAt = nowIso;
    this.recordHistory(
      finding.id,
      fromStatus,
      input.status,
      fromVerification,
      toVerification,
      input.actor,
      input.note,
      nowIso,
    );
    return { finding: clone(finding), changed: true };
  }

  async getFindingHistory(findingId: string): Promise<FindingHistoryEntry[]> {
    return this.findingHistory
      .filter((entry) => entry.findingId === findingId)
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt) || a.id - b.id)
      .map(clone);
  }

  async resolveMissingFindings(scopeKey: string, jobId: string, now: Date): Promise<Finding[]> {
    const nowIso = iso(now);
    const resolved: Finding[] = [];
    for (const finding of this.findings.values()) {
      if (
        finding.scopeKey !== scopeKey ||
        finding.lastJobId === jobId ||
        (finding.status !== 'open' && finding.status !== 'confirmed')
      ) {
        continue;
      }
      const fromStatus = finding.status;
      finding.status = 'resolved';
      finding.updatedAt = nowIso;
      this.recordHistory(
        finding.id,
        fromStatus,
        'resolved',
        finding.verificationStatus,
        finding.verificationStatus,
        'system',
        `Not reported by successful scan job ${jobId}`,
        nowIso,
      );
      resolved.push(clone(finding));
    }
    return resolved;
  }

  async createSchedule(input: CreateScheduleInput): Promise<Schedule> {
    const nowIso = iso(input.now);
    const schedule: Schedule = {
      id: crypto.randomUUID(),
      name: input.name,
      profileId: input.profileId,
      tool: input.tool,
      target: input.target,
      targetKind: input.targetKind,
      intervalSeconds: input.intervalSeconds,
      enabled: input.enabled,
      nextRunAt: iso(input.nextRunAt),
      lastRunAt: null,
      lastJobId: null,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    this.schedules.set(schedule.id, schedule);
    return clone(schedule);
  }

  async getSchedule(id: string): Promise<Schedule | null> {
    const schedule = this.schedules.get(id);
    return schedule ? clone(schedule) : null;
  }

  async listSchedules(): Promise<Schedule[]> {
    return [...this.schedules.values()]
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
      .map(clone);
  }

  async deleteSchedule(id: string): Promise<boolean> {
    return this.schedules.delete(id);
  }

  async listDueSchedules(now: Date, limit: number): Promise<Schedule[]> {
    return [...this.schedules.values()]
      .filter((schedule) => schedule.enabled && schedule.nextRunAt <= iso(now))
      .sort((a, b) => a.nextRunAt.localeCompare(b.nextRunAt))
      .slice(0, limit)
      .map(clone);
  }

  async advanceSchedule(
    id: string,
    now: Date,
    nextRunAt: Date,
    lastJobId: string | null,
  ): Promise<boolean> {
    const schedule = this.schedules.get(id);
    if (!schedule || !schedule.enabled || schedule.nextRunAt > iso(now)) {
      return false;
    }
    schedule.lastRunAt = iso(now);
    if (lastJobId !== null) {
      // Match PostgreSQL: a failed or duplicate enqueue must not erase the
      // last job id from an earlier successful run.
      schedule.lastJobId = lastJobId;
    }
    schedule.nextRunAt = iso(nextRunAt);
    schedule.updatedAt = iso(now);
    return true;
  }

  async reportSummary(query: ReportQuery): Promise<ReportSummary> {
    const summary = emptySummary(query.until);
    summary.since = query.since ? iso(query.since) : null;
    const sinceIso = query.since ? iso(query.since) : null;
    const untilIso = iso(query.until);

    for (const finding of this.findings.values()) {
      if (finding.lastSeenAt > untilIso) {
        continue;
      }
      if (sinceIso && finding.lastSeenAt < sinceIso) {
        continue;
      }
      summary.totalFindings += 1;
      summary.bySeverity[finding.severity] = (summary.bySeverity[finding.severity] ?? 0) + 1;
      summary.byStatus[finding.status] = (summary.byStatus[finding.status] ?? 0) + 1;
      summary.byTool[finding.tool] = (summary.byTool[finding.tool] ?? 0) + 1;
      if (finding.status === 'open') {
        summary.openBySeverity[finding.severity] = (summary.openBySeverity[finding.severity] ?? 0) + 1;
      }
    }
    for (const job of this.jobs.values()) {
      if (job.createdAt > untilIso) {
        continue;
      }
      if (sinceIso && job.createdAt < sinceIso) {
        continue;
      }
      summary.totalJobs += 1;
      summary.jobsByStatus[job.status] = (summary.jobsByStatus[job.status] ?? 0) + 1;
    }
    return summary;
  }

  async ping(): Promise<void> {
    // In-memory store is always available.
  }

  async close(): Promise<void> {
    // Nothing to close.
  }

  private recordHistory(
    findingId: string,
    fromStatus: FindingStatus | null,
    toStatus: FindingStatus,
    fromVerification: VerificationStatus | null,
    toVerification: VerificationStatus,
    actor: string,
    note: string,
    createdAt: string,
  ): void {
    this.historySequence += 1;
    this.findingHistory.push({
      id: this.historySequence,
      findingId,
      fromStatus,
      toStatus,
      fromVerification,
      toVerification,
      actor,
      note,
      createdAt,
    });
  }
}
