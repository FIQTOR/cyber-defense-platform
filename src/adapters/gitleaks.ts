import path from 'node:path';
import type { FindingDraft, TargetKind, ToolMetadata } from '../core/types.js';
import {
  asNumber,
  asPositiveLine,
  asRecord,
  asString,
  ensureArray,
  getEnumOption,
  isoOrFallback,
  stringArray,
  type InvocationContext,
  type ParseContext,
  type ToolAdapter,
  type ToolInvocation,
} from './base.js';

export class GitleaksAdapter implements ToolAdapter {
  readonly metadata: ToolMetadata = {
    name: 'gitleaks',
    displayName: 'Gitleaks',
    license: 'MIT',
    repository: 'https://github.com/gitleaks/gitleaks',
    binary: 'gitleaks',
    capabilities: ['secrets'],
    targetKinds: ['git', 'path'],
    interfaceDescription:
      'gitleaks git|git --pre-commit --staged|dir --report-format json --report-path <file> --redact --no-banner --exit-code 0 <target>',
    retainsArtifact: false,
    limits: [
      'Gitleaks detects patterns. It does not verify whether a credential is live.',
      'Secret, Match, and Line content are discarded; only locations and rule metadata are stored.',
      'Git mode depends on the repository history available to the worker.',
    ],
  };

  readonly targetKinds: readonly TargetKind[] = ['git', 'path'];

  buildInvocation(context: InvocationContext): ToolInvocation {
    const requested = getEnumOption(context.options, 'mode', ['git', 'dir', 'staged'] as const);
    if ((requested === 'git' || requested === 'staged') && context.job.targetKind !== 'git') {
      throw new Error('Gitleaks git and staged modes require a git target');
    }
    if (requested === 'dir' && context.job.targetKind !== 'path') {
      throw new Error('Gitleaks dir mode requires a path target');
    }
    const reportFile = path.join(context.workDir, 'gitleaks.json');
    const commandArgs =
      requested === 'staged'
        ? ['git', '--pre-commit', '--staged']
        : requested === 'git'
          ? ['git']
          : ['dir'];
    return {
      mode: 'process',
      command: 'gitleaks',
      args: [
        ...commandArgs,
        '--report-format',
        'json',
        '--report-path',
        reportFile,
        '--redact',
        '--no-banner',
        '--exit-code',
        '0',
        context.target,
      ],
      output: 'file',
      reportFile,
      acceptedExitCodes: [0],
    };
  }

  parse(context: ParseContext): FindingDraft[] {
    const items = ensureArray(context.rawOutput, 'Gitleaks');
    return items.map((entry) => {
      const finding = asRecord(entry);
      const ruleId = asString(finding.RuleID, 'gitleaks-rule');
      const description = asString(finding.Description, `Potential secret matched rule ${ruleId}`);
      const file = asString(finding.File);
      const startLine = asPositiveLine(finding.StartLine);
      const endLine = asPositiveLine(finding.EndLine);
      const commit = asString(finding.Commit);
      const tags = stringArray(finding.Tags);
      const toolFingerprint = asString(finding.Fingerprint);
      const entropy = asNumber(finding.Entropy);

      const evidence: Record<string, unknown> = {
        ruleId,
        file: file || null,
        startLine: startLine ?? null,
        endLine: endLine ?? null,
        commit: commit || null,
        tags,
        entropy: entropy ?? null,
        matchStored: false,
        secretStored: false,
      };

      return {
        tool: 'gitleaks',
        ruleId,
        title: description.split('\n')[0]?.slice(0, 200) || ruleId,
        description,
        cwe: [],
        cve: [],
        asset: context.job.target,
        file: file || undefined,
        line: startLine,
        severity: 'high',
        confidence: 'high',
        evidence,
        detectedAt: isoOrFallback(finding.Date, context.now),
        remediation:
          'Revoke and rotate this credential, remove it from the code and Git history, and prevent recurrence with a pre-commit secret scan.',
        verificationStatus: 'unverified',
        references: ['https://github.com/gitleaks/gitleaks'],
        dedupeHint:
          toolFingerprint ||
          `${commit || 'working-tree'}|${file}|${ruleId}|${startLine ?? 0}|${endLine ?? 0}`,
      };
    });
  }
}
