import type { Finding, Job, Severity } from '../core/types.js';
import type { PlatformRepository } from '../persistence/repository.js';

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
  unknown: 0,
};

export function isSeverity(value: string): value is Severity {
  return Object.prototype.hasOwnProperty.call(SEVERITY_RANK, value);
}

/**
 * Read every finding observed by one job. The API paginates at 200 findings, so
 * a security gate must not stop after the first page.
 */
export async function listAllJobFindings(
  repository: Pick<PlatformRepository, 'listFindings'>,
  jobId: string,
  pageSize = 200,
): Promise<Finding[]> {
  const limit = Math.min(Math.max(Math.trunc(pageSize), 1), 200);
  const all: Finding[] = [];
  let offset = 0;
  for (;;) {
    const page = await repository.listFindings({ jobId, limit, offset });
    all.push(...page);
    if (page.length < limit) {
      return all;
    }
    offset += page.length;
    if (offset > 10_000_000) {
      throw new Error('Too many findings to evaluate the security gate');
    }
  }
}

const NON_BLOCKING_STATUSES = new Set(['false_positive', 'accepted_risk', 'resolved']);

export function failingFindings(findings: Finding[], failOn: Severity): Finding[] {
  const threshold = SEVERITY_RANK[failOn];
  return findings.filter(
    (finding) =>
      !NON_BLOCKING_STATUSES.has(finding.status) && SEVERITY_RANK[finding.severity] >= threshold,
  );
}

/**
 * Upper bound for one CLI `--wait` run: every attempt timeout, every retry
 * backoff (capped at 60 seconds like the worker), and fixed overhead.
 */
export function waitDeadlineMs(
  job: Pick<Job, 'timeoutMs' | 'maxRetries'>,
  retryBaseMs: number,
): number {
  let total = 0;
  for (let attempt = 0; attempt <= job.maxRetries; attempt += 1) {
    total += job.timeoutMs;
    total += 5000;
    if (attempt < job.maxRetries) {
      total += Math.min(60000, retryBaseMs * 2 ** attempt);
    }
  }
  return total + 15000;
}
