import path from 'node:path';
import type { FindingDraft, TargetKind, ToolMetadata } from '../core/types.js';
import {
  asPositiveLine,
  asRecord,
  asString,
  ensureObject,
  extractUrls,
  getOptionalStringOption,
  isoOrFallback,
  type InvocationContext,
  type ParseContext,
  type ToolAdapter,
  type ToolInvocation,
} from './base.js';
import {
  extractCveIds,
  extractCweIds,
  normalizeConfidence,
  normalizeSeverity,
} from '../core/findings.js';
import { redactText } from '../core/redaction.js';

export class SemgrepAdapter implements ToolAdapter {
  readonly metadata: ToolMetadata = {
    name: 'semgrep',
    displayName: 'Semgrep',
    license: 'LGPL-2.1 (Community Edition engine)',
    repository: 'https://github.com/semgrep/semgrep',
    binary: 'semgrep',
    capabilities: ['sast'],
    targetKinds: ['path'],
    interfaceDescription: 'semgrep scan --config <config> --json --output <file> <target>',
    retainsArtifact: false,
    limits: [
      'Detection coverage depends on the selected ruleset and its licenses.',
      'The adapter does not apply fixes automatically.',
    ],
  };

  readonly targetKinds: readonly TargetKind[] = ['path'];

  buildInvocation(context: InvocationContext): ToolInvocation {
    const profileConfig = getOptionalStringOption(context.options, 'config');
    const envSource = context.env ?? process.env;
    const envConfig = envSource.SEMGREP_CONFIG?.trim() || undefined;
    const configured = profileConfig ?? envConfig ?? 'p/default';
    const config = /^-/.test(configured) ? '' : configured;
    if (config.length === 0 || config.length > 500) {
      throw new Error('Profile option config is invalid');
    }
    const reportFile = path.join(context.workDir, 'semgrep.json');
    return {
      mode: 'process',
      command: 'semgrep',
      args: ['scan', '--config', config, '--json', '--output', reportFile, '--metrics=off', context.target],
      output: 'file',
      reportFile,
      acceptedExitCodes: [0, 1],
    };
  }

  parse(context: ParseContext): FindingDraft[] {
    const data = ensureObject(context.rawOutput, 'Semgrep');
    const results = data.results;
    if (!Array.isArray(results)) {
      throw new Error('Semgrep report is missing the results array');
    }

    return results.map((entry) => {
      const result = asRecord(entry);
      const extra = asRecord(result.extra);
      const metadata = asRecord(extra.metadata);
      const checkId = asString(result.check_id, 'semgrep-rule');
      const message = asString(extra.message, checkId);
      const start = asRecord(result.start);
      const end = asRecord(result.end);
      const startLine = asPositiveLine(start.line);
      const endLine = asPositiveLine(end.line);
      const file = asString(result.path);
      const cwe = extractCweIds(metadata.cwe);
      const cve = extractCveIds(metadata.cve);
      const fix = asString(extra.fix).trim();
      const metadataConfidence = metadata.confidence ?? 'medium';
      const snippet = asString(extra.lines);
      const messageText = message.trim();

      const evidence: Record<string, unknown> = {
        checkId,
        path: file,
        startLine: startLine ?? null,
        endLine: endLine ?? null,
        message: redactText(messageText, 1000),
        snippet: redactText(snippet, 2000),
      };
      if (metadata.category !== undefined) {
        evidence.category = metadata.category;
      }
      if (metadata.owasp !== undefined) {
        evidence.owasp = metadata.owasp;
      }

      return {
        tool: 'semgrep',
        ruleId: checkId,
        title: messageText.split('\n')[0]?.slice(0, 200) || checkId,
        description: messageText || `Semgrep rule ${checkId} matched.`,
        cwe,
        cve,
        asset: context.job.target,
        file: file || undefined,
        line: startLine,
        severity: normalizeSeverity(extra.severity),
        confidence: normalizeConfidence(metadataConfidence),
        evidence,
        detectedAt: isoOrFallback(undefined, context.now),
        remediation: fix
          ? `Semgrep suggested change (review before applying): ${fix}`
          : 'Review the matched code and remove the insecure pattern. Rescan to verify the fix.',
        verificationStatus: 'unverified',
        references: extractUrls(metadata.references),
      };
    });
  }
}
