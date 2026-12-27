import { pathToFileURL } from 'node:url';
import type { FindingDraft, TargetKind, ToolMetadata } from '../core/types.js';
import {
  asBoolean,
  asNumber,
  asPositiveLine,
  asRecord,
  asString,
  getEnumOption,
  getOptionalStringOption,
  isoOrFallback,
  parseJsonLines,
  type InvocationContext,
  type ParseContext,
  type ToolAdapter,
  type ToolInvocation,
} from './base.js';

const RESULT_TYPES = ['verified', 'unknown', 'unverified', 'filtered_unverified'] as const;

function parseResultsOption(value: string | undefined): string {
  const fallback = 'verified,unknown,unverified';
  const raw = value ?? fallback;
  const parts = raw.split(',').map((part) => part.trim()).filter((part) => part.length > 0);
  if (parts.length === 0 || parts.some((part) => !RESULT_TYPES.includes(part as (typeof RESULT_TYPES)[number]))) {
    throw new Error(`Profile option results must be a comma-separated list of: ${RESULT_TYPES.join(', ')}`);
  }
  return [...new Set(parts)].join(',');
}

function sourceLocation(sourceMetadata: unknown): Record<string, unknown> {
  const metadata = asRecord(sourceMetadata);
  const data = asRecord(metadata.Data ?? metadata.data);
  const keys = Object.keys(data);
  if (keys.length === 0) {
    return {};
  }
  // Source metadata has one data source key (for example Git or Filesystem).
  const first = asRecord(data[keys[0] as string]);
  return first;
}

export class TruffleHogAdapter implements ToolAdapter {
  readonly metadata: ToolMetadata = {
    name: 'trufflehog',
    displayName: 'TruffleHog',
    license: 'AGPL-3.0',
    repository: 'https://github.com/trufflesecurity/trufflehog',
    binary: 'trufflehog',
    capabilities: ['secrets'],
    targetKinds: ['git', 'path'],
    interfaceDescription:
      'trufflehog git file://<repo>|filesystem <path> --json --no-update --results=<types>',
    retainsArtifact: false,
    limits: [
      'Raw secret values are never stored. Only detector metadata and location are kept.',
      'Only local Git and filesystem sources are exposed in this release.',
      'Unverified detections are not confirmed vulnerabilities.',
    ],
  };

  readonly targetKinds: readonly TargetKind[] = ['git', 'path'];

  buildInvocation(context: InvocationContext): ToolInvocation {
    const scope = getEnumOption(context.options, 'scope', ['git', 'filesystem'] as const);
    if (scope === 'git' && context.job.targetKind !== 'git') {
      throw new Error('TruffleHog git scope requires a git target');
    }
    if (scope === 'filesystem' && context.job.targetKind !== 'path') {
      throw new Error('TruffleHog filesystem scope requires a path target');
    }
    const results = parseResultsOption(getOptionalStringOption(context.options, 'results'));
    const args =
      scope === 'git'
        ? ['git', pathToFileURL(context.target).href]
        : ['filesystem', context.target];
    args.push('--json', '--no-update', `--results=${results}`);
    if (context.options.noVerification === true) {
      args.push('--no-verification');
    }
    return {
      mode: 'process',
      command: 'trufflehog',
      args,
      output: 'stdout',
      acceptedExitCodes: [0],
    };
  }

  parse(context: ParseContext): FindingDraft[] {
    const items = parseJsonLines(context.rawOutput, 'TruffleHog', 1_000_000);
    return items.map((entry) => {
      const finding = asRecord(entry);
      const detectorName = asString(finding.DetectorName, 'UnknownDetector');
      const detectorType = asNumber(finding.DetectorType);
      const verified = asBoolean(finding.Verified);
      const sourceMetadata = finding.SourceMetadata;
      const location = sourceLocation(sourceMetadata);
      const file = asString(location.file ?? location.path);
      const line = asPositiveLine(location.line);
      const commit = asString(location.commit);
      const repository = asString(location.repository);
      const timestamp = location.timestamp;
      const decoder = asString(finding.DecoderName);

      const evidence: Record<string, unknown> = {
        detector: detectorName,
        detectorType: detectorType ?? null,
        verified,
        sourceType: asString(finding.SourceType) || null,
        sourceName: asString(finding.SourceName) || null,
        decoder: decoder || null,
        location: {
          file: file || null,
          line: line ?? null,
          commit: commit || null,
          timestamp: timestamp ?? null,
        },
        verificationStatus: verified ? 'tool_verified' : 'unverified',
        rawStored: false,
      };

      return {
        tool: 'trufflehog',
        ruleId: `trufflehog:${detectorName}`,
        title: `${detectorName} credential${verified ? ' (verified)' : ''}`,
        description: verified
          ? `TruffleHog verified an active ${detectorName} credential.`
          : `TruffleHog detected a possible ${detectorName} credential. Liveness has not been confirmed.`,
        cwe: [],
        cve: [],
        asset: context.job.target,
        file: file || undefined,
        line,
        severity: verified ? 'high' : 'medium',
        confidence: verified ? 'high' : 'medium',
        evidence,
        detectedAt: isoOrFallback(timestamp, context.now),
        remediation: verified
          ? 'This credential is live. Revoke and rotate it now, remove it from history, and review access logs.'
          : 'Confirm whether this credential is live. If valid, revoke and rotate it, then remove it from history.',
        verificationStatus: verified ? 'tool_verified' : 'unverified',
        references: ['https://github.com/trufflesecurity/trufflehog'],
        dedupeHint: `${detectorName}|${repository || ''}|${commit}|${file}|${line ?? 0}`,
      };
    });
  }
}
