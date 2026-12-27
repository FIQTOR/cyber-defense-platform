import type {
  Finding,
  FindingFilter,
  FindingHistoryEntry,
  FindingStatus,
  Job,
  JobFilter,
  JobLogEntry,
  JobResultSummary,
  JobSource,
  JobStatus,
  ReportSummary,
  Schedule,
  TargetKind,
} from '../core/types.js';

export interface CreateJobInput {
  profileId: string;
  tool: string;
  target: string;
  targetKind: TargetKind;
  maxRetries: number;
  timeoutMs: number;
  dedupeKey: string;
  scopeKey: string;
  options: Record<string, unknown>;
  autoResolve: boolean;
  source: JobSource;
  requestedBy: string;
  scheduledAt: Date;
  now: Date;
}

export interface JobAttemptOutcome {
  /** Attempt number that produced this outcome. A newer attempt cannot be overwritten. */
  attempts: number;
  status: 'succeeded' | 'failed' | 'timed_out' | 'cancelled' | 'queued';
  errorCode?: string;
  errorMessage?: string;
  resultSummary?: JobResultSummary;
  retryAt?: Date;
  now: Date;
}

export interface SaveFindingInput {
  finding: Finding;
  now: Date;
}

export interface SaveFindingResult {
  finding: Finding;
  created: boolean;
  reopened: boolean;
}

export interface UpdateFindingStatusInput {
  findingId: string;
  status: FindingStatus;
  actor: string;
  note: string;
  now: Date;
}

export interface UpdateFindingStatusResult {
  finding: Finding;
  changed: boolean;
}

export interface CreateScheduleInput {
  name: string;
  profileId: string;
  tool: string;
  target: string;
  targetKind: TargetKind;
  intervalSeconds: number;
  nextRunAt: Date;
  enabled: boolean;
  now: Date;
}

export interface ReportQuery {
  since: Date | null;
  until: Date;
}

export interface CancelJobResult {
  job: Job;
  changed: boolean;
}

export interface PlatformRepository {
  // Jobs
  createJob(input: CreateJobInput): Promise<{ job: Job; created: boolean }>;
  getJob(id: string): Promise<Job | null>;
  listJobs(filter: JobFilter): Promise<Job[]>;
  claimNextJob(now: Date): Promise<Job | null>;
  heartbeatJob(jobId: string, now: Date): Promise<void>;
  recoverStaleJobs(now: Date, staleAfterMs: number): Promise<number>;
  finishJobAttempt(jobId: string, outcome: JobAttemptOutcome): Promise<Job>;
  requestCancel(jobId: string, now: Date): Promise<CancelJobResult | null>;
  appendJobLog(
    jobId: string,
    level: JobLogEntry['level'],
    message: string,
    ts: Date,
  ): Promise<void>;
  listJobLogs(jobId: string): Promise<JobLogEntry[]>;

  // Findings
  saveFinding(input: SaveFindingInput): Promise<SaveFindingResult>;
  getFinding(id: string): Promise<Finding | null>;
  getFindingByFingerprint(fingerprint: string): Promise<Finding | null>;
  listFindings(filter: FindingFilter): Promise<Finding[]>;
  updateFindingStatus(input: UpdateFindingStatusInput): Promise<UpdateFindingStatusResult | null>;
  getFindingHistory(findingId: string): Promise<FindingHistoryEntry[]>;
  resolveMissingFindings(scopeKey: string, jobId: string, now: Date): Promise<Finding[]>;

  // Schedules
  createSchedule(input: CreateScheduleInput): Promise<Schedule>;
  getSchedule(id: string): Promise<Schedule | null>;
  listSchedules(): Promise<Schedule[]>;
  deleteSchedule(id: string): Promise<boolean>;
  listDueSchedules(now: Date, limit: number): Promise<Schedule[]>;
  advanceSchedule(
    id: string,
    now: Date,
    nextRunAt: Date,
    lastJobId: string | null,
  ): Promise<boolean>;

  // Reports and lifecycle
  reportSummary(query: ReportQuery): Promise<ReportSummary>;
  ping(): Promise<void>;
  close(): Promise<void>;
}

export const TERMINAL_STATUSES: readonly JobStatus[] = [
  'succeeded',
  'failed',
  'timed_out',
  'cancelled',
];

export function emptySummary(now: Date): ReportSummary {
  return {
    since: null,
    until: now.toISOString(),
    totalFindings: 0,
    bySeverity: {},
    byStatus: {},
    byTool: {},
    openBySeverity: {},
    totalJobs: 0,
    jobsByStatus: {},
  };
}
