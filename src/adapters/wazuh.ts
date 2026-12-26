import type { FindingDraft, Severity, TargetKind, ToolMetadata } from '../core/types.js';
import {
  asNumber,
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
import { redactText, sanitizeEvidence, sanitizeText } from '../core/redaction.js';

export function wazuhSeverity(level: number | undefined): Severity {
  if (level === undefined) {
    return 'unknown';
  }
  if (level >= 12) {
    return 'critical';
  }
  if (level >= 8) {
    return 'high';
  }
  if (level >= 5) {
    return 'medium';
  }
  if (level >= 3) {
    return 'low';
  }
  return 'info';
}

export class WazuhAdapter implements ToolAdapter {
  readonly metadata: ToolMetadata = {
    name: 'wazuh',
    displayName: 'Wazuh alerts',
    license: 'GPL-2.0 (some components AGPL-3.0-or-later)',
    repository: 'https://github.com/wazuh/wazuh',
    binary: null,
    capabilities: ['log-analysis', 'intrusion-detection', 'runtime'],
    targetKinds: ['file'],
    interfaceDescription: 'Read JSON alert lines from a Wazuh alerts.json file',
    retainsArtifact: false,
    limits: [
      'This adapter imports alerts only. It does not deploy agents, change rules, or call the Wazuh API.',
      'A job reads the file once. Use a schedule for repeated ingestion.',
      'Host configuration auditing is visible only when Wazuh emits an alert for it.',
    ],
  };

  readonly targetKinds: readonly TargetKind[] = ['file'];

  buildInvocation(context: InvocationContext): ToolInvocation {
    getIntegerOption(context.options, 'maxLines', 5000, 1, 100000);
    return { mode: 'read-file', file: context.target };
  }

  parse(context: ParseContext): FindingDraft[] {
    const maxLines = getIntegerOption(context.options, 'maxLines', 5000, 1, 100000);
    const items = parseJsonLines(context.rawOutput, 'Wazuh alerts', maxLines);
    return items.map((entry, index) => {
      const alert = asRecord(entry);
      const rule = asRecord(alert.rule);
      const ruleId = asString(rule.id);
      const description = asString(rule.description).trim();
      if (!ruleId || !description) {
        throw new Error(`Wazuh alert at line ${index + 1} is missing rule.id or rule.description`);
      }
      const level = asNumber(rule.level);
      const agent = asRecord(alert.agent);
      const manager = asRecord(alert.manager);
      const agentName = asString(agent.name);
      const agentId = asString(agent.id);
      const agentIp = asString(agent.ip);
      const managerName = asString(manager.name);
      const location = asString(alert.location);
      const fullLog = asString(alert.full_log);
      const alertId = asString(alert.id);
      const timestamp = alert.timestamp;
      const mitre = asRecord(rule.mitre);

      const asset = agentName || agentId || (managerName ? `manager:${managerName}` : context.job.target);
      const dedupeHint =
        alertId || sha256Hex(`${asString(timestamp)}|${ruleId}|${asset}|${fullLog}`);

      const evidence: Record<string, unknown> = {
        alertId: alertId || null,
        ruleId,
        ruleLevel: level ?? null,
        ruleGroups: stringArray(rule.groups).slice(0, 20),
        agent: {
          id: agentId || null,
          name: agentName || null,
          ip: agentIp || null,
        },
        manager: managerName || null,
        location: location || null,
        fullLog: fullLog ? redactText(fullLog, 1000) : null,
        data: sanitizeEvidence(asRecord(alert.data)),
      };
      if (mitre.id !== undefined || mitre.technique !== undefined) {
        evidence.mitre = sanitizeEvidence(mitre);
      }

      return {
        tool: 'wazuh',
        ruleId: `wazuh:${ruleId}`,
        title: description,
        description: `${description} (Wazuh rule ${ruleId}, level ${level ?? 'unknown'}).`,
        cwe: [],
        cve: [],
        asset: sanitizeText(asset, 500),
        file: location || undefined,
        severity: wazuhSeverity(level),
        confidence: 'high',
        evidence,
        detectedAt: isoOrFallback(timestamp, context.now),
        remediation: `Review Wazuh alert ${ruleId} on ${asset}, validate the activity, and apply the response playbook for this rule.`,
        verificationStatus: 'unverified',
        references: ['https://documentation.wazuh.com/current/user-manual/manager/alert-management.html'],
        dedupeHint,
      };
    });
  }
}
