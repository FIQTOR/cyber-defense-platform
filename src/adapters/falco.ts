import type { FindingDraft, Severity, TargetKind, ToolMetadata } from '../core/types.js';
import {
  asRecord,
  asString,
  getIntegerOption,
  isoOrFallback,
  parseJsonLines,
  stringArray,
  type InvocationContext,
  type ParseContext,
  type ToolAdapter,
  type ToolInvocation,
} from './base.js';
import { sha256Hex } from '../core/findings.js';
import { sanitizeEvidence, sanitizeText } from '../core/redaction.js';

export function falcoSeverity(priority: string): Severity {
  const normalized = priority.trim().toLowerCase();
  if (normalized === 'emergency' || normalized === 'alert' || normalized === 'critical') {
    return 'critical';
  }
  if (normalized === 'error') {
    return 'high';
  }
  if (normalized === 'warning') {
    return 'medium';
  }
  if (normalized === 'notice') {
    return 'low';
  }
  if (normalized === 'informational' || normalized === 'info' || normalized === 'debug') {
    return 'info';
  }
  return 'unknown';
}

const OUTPUT_FIELD_ALLOWLIST = [
  'container.id',
  'container.name',
  'container.image.repository',
  'k8s.ns.name',
  'k8s.pod.name',
  'proc.name',
  'proc.pname',
  'proc.cmdline',
  'proc.exepath',
  'user.name',
  'fd.name',
  'evt.type',
  'syscall.type',
];

export class FalcoAdapter implements ToolAdapter {
  readonly metadata: ToolMetadata = {
    name: 'falco',
    displayName: 'Falco alerts',
    license: 'Apache-2.0',
    repository: 'https://github.com/falcosecurity/falco',
    binary: null,
    capabilities: ['runtime', 'intrusion-detection'],
    targetKinds: ['file'],
    interfaceDescription: 'Read JSON alert lines from Falco file output (json_output: true)',
    retainsArtifact: false,
    limits: [
      'This adapter imports alerts only. It does not install or run the Falco driver.',
      'Falco gRPC output is not used because Falco 0.44 removed it.',
      'A job reads the file once. Use a schedule for repeated ingestion.',
    ],
  };

  readonly targetKinds: readonly TargetKind[] = ['file'];

  buildInvocation(context: InvocationContext): ToolInvocation {
    getIntegerOption(context.options, 'maxLines', 5000, 1, 100000);
    return { mode: 'read-file', file: context.target };
  }

  parse(context: ParseContext): FindingDraft[] {
    const maxLines = getIntegerOption(context.options, 'maxLines', 5000, 1, 100000);
    const items = parseJsonLines(context.rawOutput, 'Falco alerts', maxLines);
    return items.map((entry, index) => {
      const alert = asRecord(entry);
      const rule = asString(alert.rule).trim();
      const priority = asString(alert.priority).trim();
      if (!rule || !priority) {
        throw new Error(`Falco alert at line ${index + 1} is missing rule or priority`);
      }
      const time = alert.time;
      const hostname = asString(alert.hostname) || context.job.target;
      const output = sanitizeText(asString(alert.output), 2000);
      const tags = stringArray(alert.tags).slice(0, 30);
      const rawFields = asRecord(alert.output_fields);
      const outputFields: Record<string, unknown> = {};
      for (const key of OUTPUT_FIELD_ALLOWLIST) {
        if (rawFields[key] !== undefined) {
          outputFields[key] = sanitizeEvidence({ [key]: rawFields[key] })[key];
        }
      }
      const containerId = asString(rawFields['container.id']);
      const podName = asString(rawFields['k8s.pod.name']);
      const cmdline = asString(rawFields['proc.cmdline']);

      const evidence: Record<string, unknown> = {
        priority,
        hostname,
        output,
        tags,
        outputFields,
        source: asString(alert.source) || null,
      };

      const asset = [hostname, podName].filter((part) => part.length > 0).join('/');
      return {
        tool: 'falco',
        ruleId: `falco:${rule}`,
        title: rule,
        description: output || `Falco rule "${rule}" triggered with priority ${priority}.`,
        cwe: [],
        cve: [],
        asset: sanitizeText(asset, 600),
        endpoint: containerId ? `container:${containerId}` : undefined,
        severity: falcoSeverity(priority),
        confidence: 'high',
        evidence,
        detectedAt: isoOrFallback(time, context.now),
        remediation: `Investigate this Falco alert on ${hostname}. Isolate the workload if the activity is unexpected, then tune the rule only after review.`,
        verificationStatus: 'unverified',
        references: ['https://falco.org/docs/outputs/channels/'],
        dedupeHint: sha256Hex(`${asString(time)}|${containerId}|${podName}|${cmdline}`),
      };
    });
  }
}
