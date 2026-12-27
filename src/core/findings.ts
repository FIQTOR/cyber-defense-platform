import crypto from 'node:crypto';
import type {
  Confidence,
  Finding,
  FindingDraft,
  Severity,
  VerificationStatus,
} from './types.js';
import { sanitizeEvidence, sanitizeText } from './redaction.js';

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
export const CONFIDENCES: readonly Confidence[] = ['high', 'medium', 'low', 'unknown'];
export const VERIFICATION_STATUSES: readonly VerificationStatus[] = [
  'unverified',
  'tool_verified',
  'human_confirmed',
];

export function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function normalizeSeverity(value: unknown): Severity {
  if (typeof value !== 'string') {
    return 'unknown';
  }
  const normalized = value.trim().toLowerCase();
  const aliases: Record<string, Severity> = {
    critical: 'critical',
    high: 'high',
    error: 'high',
    medium: 'medium',
    moderate: 'medium',
    warning: 'medium',
    warn: 'medium',
    low: 'low',
    info: 'info',
    informational: 'info',
    information: 'info',
    unknown: 'unknown',
    none: 'info',
  };
  return aliases[normalized] ?? 'unknown';
}

export function normalizeConfidence(value: unknown): Confidence {
  if (typeof value !== 'string') {
    return 'unknown';
  }
  const normalized = value.trim().toLowerCase();
  const aliases: Record<string, Confidence> = {
    high: 'high',
    error: 'high',
    certain: 'high',
    medium: 'medium',
    moderate: 'medium',
    warning: 'medium',
    warn: 'medium',
    low: 'low',
    info: 'low',
    informational: 'low',
    unknown: 'unknown',
  };
  return aliases[normalized] ?? 'unknown';
}

/** Extract normalized CWE IDs from strings, arrays, or nested values. */
export function extractCweIds(value: unknown): string[] {
  const result = new Set<string>();
  const visit = (input: unknown): void => {
    if (typeof input === 'string') {
      for (const match of input.matchAll(/CWE-(\d+)/gi)) {
        if (match[1]) {
          result.add(`CWE-${Number(match[1])}`);
        }
      }
    } else if (Array.isArray(input)) {
      for (const item of input) {
        visit(item);
      }
    }
  };
  visit(value);
  return [...result].sort((a, b) => Number(a.slice(4)) - Number(b.slice(4)));
}

/** Extract normalized CVE IDs from strings, arrays, or nested values. */
export function extractCveIds(value: unknown): string[] {
  const result = new Set<string>();
  const visit = (input: unknown): void => {
    if (typeof input === 'string') {
      for (const match of input.matchAll(/CVE-\d{4}-\d{4,}/gi)) {
        result.add(match[0].toUpperCase());
      }
    } else if (Array.isArray(input)) {
      for (const item of input) {
        visit(item);
      }
    }
  };
  visit(value);
  return [...result].sort();
}

export function isValidIsoDate(value: string): boolean {
  return !Number.isNaN(Date.parse(value));
}

function toIsoOrThrow(value: string, field: string): string {
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) {
    throw new Error(`Invalid ${field} timestamp: ${value}`);
  }
  return new Date(parsed).toISOString();
}

function requireText(value: unknown, field: string, maxLength: number): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Finding field "${field}" is required`);
  }
  return sanitizeText(value.trim(), maxLength);
}

export interface FindingBuildContext {
  jobId: string;
  profileId: string;
  scopeKey: string;
  now: Date;
}

/**
 * Validate and normalize an adapter draft into the standard finding shape.
 * This only adds platform metadata. It never changes verification status.
 */
export function buildFinding(
  draft: FindingDraft,
  asvs: string[],
  context: FindingBuildContext,
): Finding {
  if (!SEVERITIES.includes(draft.severity)) {
    throw new Error(`Invalid severity: ${String(draft.severity)}`);
  }
  if (!CONFIDENCES.includes(draft.confidence)) {
    throw new Error(`Invalid confidence: ${String(draft.confidence)}`);
  }
  if (!VERIFICATION_STATUSES.includes(draft.verificationStatus)) {
    throw new Error(`Invalid verification status: ${String(draft.verificationStatus)}`);
  }

  const tool = requireText(draft.tool, 'tool', 100);
  const ruleId = requireText(draft.ruleId, 'ruleId', 300);
  const title = requireText(draft.title, 'title', 500);
  const description = sanitizeText(draft.description ?? '', 4000);
  const asset = requireText(draft.asset, 'asset', 1000);
  const file = draft.file ? sanitizeText(draft.file, 1000) : null;
  const endpoint = draft.endpoint ? sanitizeText(draft.endpoint, 2000) : null;
  const line = draft.line === undefined || draft.line === null ? null : Math.trunc(Number(draft.line));
  if (line !== null && (!Number.isFinite(line) || line < 1)) {
    throw new Error('Finding line must be a positive integer');
  }

  const cwe = [...new Set(draft.cwe.map((id) => id.toUpperCase()))]
    .filter((id) => /^CWE-\d+$/.test(id))
    .sort((a, b) => Number(a.slice(4)) - Number(b.slice(4)));
  const cve = [...new Set(draft.cve.map((id) => id.toUpperCase()))]
    .filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id))
    .sort();
  const detectedAt = toIsoOrThrow(draft.detectedAt, 'detectedAt');
  const nowIso = context.now.toISOString();
  const references = [...new Set(draft.references.filter((ref) => /^https?:\/\//i.test(ref)))].slice(0, 30);
  const safeAsvs = [...new Set(asvs.filter((id) => /^V\d+(\.\d+)+$/.test(id)))];
  const dedupeHint = draft.dedupeHint ? sanitizeText(draft.dedupeHint, 1000) : '';
  const fingerprint = sha256Hex(
    JSON.stringify(['cdp-finding-v1', tool, ruleId, asset, file ?? '', line ?? 0, dedupeHint]),
  );

  let correlationKey: string;
  if (cve[0]) {
    correlationKey = sha256Hex(`cve|${asset}|${cve[0]}`);
  } else if (file && cwe[0]) {
    correlationKey = sha256Hex(`location|${asset}|${file}|${line ?? 0}|${cwe[0]}`);
  } else {
    correlationKey = sha256Hex(`rule|${asset}|${ruleId}`);
  }

  return {
    id: crypto.randomUUID(),
    fingerprint,
    correlationKey,
    tool,
    ruleId,
    title,
    description,
    cwe,
    cve,
    asset,
    file,
    line,
    endpoint,
    severity: draft.severity,
    confidence: draft.confidence,
    evidence: sanitizeEvidence(draft.evidence ?? {}),
    detectedAt,
    firstSeenAt: nowIso,
    lastSeenAt: nowIso,
    remediation: sanitizeText(draft.remediation ?? '', 4000),
    verificationStatus: draft.verificationStatus,
    status: 'open',
    asvs: safeAsvs,
    references,
    scopeKey: context.scopeKey,
    profileId: context.profileId,
    firstJobId: context.jobId,
    lastJobId: context.jobId,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
}
