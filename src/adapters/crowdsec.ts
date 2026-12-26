import type { FindingDraft, TargetKind, ToolMetadata } from '../core/types.js';
import {
  asNumber,
  asRecord,
  asString,
  ensureArray,
  getIntegerOption,
  getOptionalStringOption,
  isoOrFallback,
  type InvocationContext,
  type ParseContext,
  type ToolAdapter,
  type ToolInvocation,
} from './base.js';
import { sanitizeText } from '../core/redaction.js';

export class CrowdSecAdapter implements ToolAdapter {
  readonly metadata: ToolMetadata = {
    name: 'crowdsec',
    displayName: 'CrowdSec alerts',
    license: 'MIT',
    repository: 'https://github.com/crowdsecurity/crowdsec',
    binary: 'cscli',
    capabilities: ['intrusion-detection', 'ip-reputation', 'log-analysis'],
    targetKinds: ['none'],
    interfaceDescription: 'cscli alerts list --output json --limit <n> [--since <duration>]',
    retainsArtifact: false,
    limits: [
      'Reads alerts through the local cscli. The worker must have cscli access to the CrowdSec installation.',
      'The adapter does not create, remove, or extend CrowdSec decisions.',
      'Only the most recent N alerts are fetched for each run. Older alerts are not closed automatically.',
    ],
  };

  readonly targetKinds: readonly TargetKind[] = ['none'];

  buildInvocation(context: InvocationContext): ToolInvocation {
    const limit = getIntegerOption(context.options, 'limit', 100, 1, 1000);
    const since = getOptionalStringOption(context.options, 'since');
    if (since !== undefined && !/^\d+(s|m|h|d)$/.test(since)) {
      throw new Error('Profile option since must look like 30m, 24h, or 7d');
    }
    const args = ['alerts', 'list', '--output', 'json', '--limit', String(limit)];
    if (since) {
      args.push('--since', since);
    }
    return {
      mode: 'process',
      command: 'cscli',
      args,
      output: 'stdout',
      acceptedExitCodes: [0],
    };
  }

  parse(context: ParseContext): FindingDraft[] {
    const items = ensureArray(context.rawOutput, 'CrowdSec');
    return items.map((entry) => {
      const alert = asRecord(entry);
      const alertId = asString(alert.id, 'unknown');
      const scenario = asString(alert.scenario, 'crowdsec/unknown');
      const message = asString(alert.message).trim() || `CrowdSec alert for scenario ${scenario}`;
      const source = asRecord(alert.source);
      const sourceIp = asString(source.ip) || asString(source.value);
      const scope = asString(source.scope);
      const country = asString(source.country);
      const decisions = Array.isArray(alert.decisions) ? alert.decisions : [];
      const safeDecisions = decisions.slice(0, 20).map((decisionEntry) => {
        const decision = asRecord(decisionEntry);
        return {
          type: asString(decision.type) || null,
          duration: asString(decision.duration) || null,
          origin: asString(decision.origin) || null,
          scenario: asString(decision.scenario) || null,
          simulated: decision.simulated === true,
        };
      });

      const evidence: Record<string, unknown> = {
        alertId,
        scenario,
        message: sanitizeText(message, 1000),
        source: {
          ip: sourceIp || null,
          scope: scope || null,
          value: asString(source.value) || null,
          country: country || null,
        },
        decisions: safeDecisions,
        eventsCount: asNumber(alert.events_count) ?? null,
        createdAt: asString(alert.created_at) || null,
      };

      const asset = sourceIp ? sanitizeText(sourceIp, 200) : 'crowdsec-local';

      return {
        tool: 'crowdsec',
        ruleId: `crowdsec:${scenario}`,
        title: scenario,
        description: message,
        cwe: [],
        cve: [],
        asset,
        endpoint: scope ? `${scope}:${sourceIp || 'unknown'}` : undefined,
        severity: decisions.length > 0 ? 'high' : 'medium',
        confidence: 'high',
        evidence,
        detectedAt: isoOrFallback(alert.created_at, context.now),
        remediation:
          decisions.length > 0
            ? 'Review the CrowdSec decision. Confirm the source is malicious before extending or removing the block.'
            : 'Review the CrowdSec alert and decide whether a remediation decision is needed.',
        verificationStatus: 'unverified',
        references: ['https://docs.crowdsec.net/docs/cscli/cscli_alerts_list/'],
        dedupeHint: alertId,
      };
    });
  }
}
