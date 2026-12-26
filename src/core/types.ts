export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';
export type Confidence = 'high' | 'medium' | 'low' | 'unknown';
export type VerificationStatus = 'unverified' | 'tool_verified' | 'human_confirmed';
export type FindingStatus =
  | 'open'
  | 'confirmed'
  | 'false_positive'
  | 'accepted_risk'
  | 'resolved';

export type TargetKind = 'path' | 'git' | 'file' | 'image' | 'url' | 'none';

export type Capability =
  | 'sast'
  | 'sca'
  | 'container'
  | 'sbom'
  | 'secrets'
  | 'dast'
  | 'log-analysis'
  | 'intrusion-detection'
  | 'runtime'
  | 'ip-reputation';

export interface ToolMetadata {
  name: string;
  displayName: string;
  license: string;
  repository: string;
  /** External command, or null for file-ingest adapters that need no binary. */
  binary: string | null;
  capabilities: Capability[];
  targetKinds: TargetKind[];
  interfaceDescription: string;
  /** True only when the adapter can produce a file artifact worth keeping. */
  retainsArtifact: boolean;
  limits: string[];
}

/** An adapter output before platform fields are added. */
export interface FindingDraft {
  tool: string;
  ruleId: string;
  title: string;
  description: string;
  cwe: string[];
  cve: string[];
  asset: string;
  file?: string;
  line?: number;
  endpoint?: string;
  severity: Severity;
  confidence: Confidence;
  evidence: Record<string, unknown>;
  detectedAt: string;
  remediation: string;
  verificationStatus: VerificationStatus;
  references: string[];
  /** Optional stable event identifier for sources where line numbers are not unique. */
  dedupeHint?: string;
}

export interface Finding {
  id: string;
  fingerprint: string;
  correlationKey: string;
  tool: string;
  ruleId: string;
  title: string;
  description: string;
  cwe: string[];
  cve: string[];
  asset: string;
  file: string | null;
  line: number | null;
  endpoint: string | null;
  severity: Severity;
  confidence: Confidence;
  evidence: Record<string, unknown>;
  detectedAt: string;
  firstSeenAt: string;
  lastSeenAt: string;
  remediation: string;
  verificationStatus: VerificationStatus;
  status: FindingStatus;
  asvs: string[];
  references: string[];
  scopeKey: string;
  profileId: string;
  firstJobId: string;
  lastJobId: string;
  createdAt: string;
  updatedAt: string;
}

export type JobStatus =
  | 'queued'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'timed_out'
  | 'cancelled';

export type JobSource = 'api' | 'cli' | 'schedule' | 'precommit';

export interface Job {
  id: string;
  profileId: string;
  tool: string;
  target: string;
  targetKind: TargetKind;
  status: JobStatus;
  attempts: number;
  maxRetries: number;
  timeoutMs: number;
  scheduledAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  cancelRequestedAt: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  dedupeKey: string;
  scopeKey: string;
  options: Record<string, unknown>;
  autoResolve: boolean;
  resultSummary: JobResultSummary | null;
  source: JobSource;
  requestedBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface JobArtifact {
  name: string;
  mediaType: string;
  bytes: number;
  sha256: string;
}

export interface JobResultSummary {
  findingCount: number;
  newFindings: number;
  reopenedFindings: number;
  resolvedFindings: number;
  artifacts: JobArtifact[];
}

export interface JobLogEntry {
  id: number;
  jobId: string;
  ts: string;
  level: 'debug' | 'info' | 'warn' | 'error';
  message: string;
}

export interface Schedule {
  id: string;
  name: string;
  profileId: string;
  tool: string;
  target: string;
  targetKind: TargetKind;
  intervalSeconds: number;
  enabled: boolean;
  nextRunAt: string;
  lastRunAt: string | null;
  lastJobId: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface FindingHistoryEntry {
  id: number;
  findingId: string;
  fromStatus: FindingStatus | null;
  toStatus: FindingStatus;
  fromVerification: VerificationStatus | null;
  toVerification: VerificationStatus;
  actor: string;
  note: string;
  createdAt: string;
}

export interface FindingFilter {
  status?: FindingStatus;
  severity?: Severity;
  tool?: string;
  asset?: string;
  cve?: string;
  profileId?: string;
  scopeKey?: string;
  jobId?: string;
  limit?: number;
  offset?: number;
}

export interface JobFilter {
  status?: JobStatus;
  profileId?: string;
  limit?: number;
  offset?: number;
}

export interface ReportSummary {
  since: string | null;
  until: string;
  totalFindings: number;
  bySeverity: Record<string, number>;
  byStatus: Record<string, number>;
  byTool: Record<string, number>;
  openBySeverity: Record<string, number>;
  totalJobs: number;
  jobsByStatus: Record<string, number>;
}

export function isTerminalJobStatus(status: JobStatus): boolean {
  return status === 'succeeded' || status === 'failed' || status === 'timed_out' || status === 'cancelled';
}
