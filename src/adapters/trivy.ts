import path from 'node:path';
import type { FindingDraft, TargetKind, ToolMetadata } from '../core/types.js';
import {
  asPositiveLine,
  asRecord,
  asString,
  ensureObject,
  extractUrls,
  getEnumOption,
  getStringOption,
  type InvocationContext,
  type ParseContext,
  type ToolAdapter,
  type ToolInvocation,
} from './base.js';
import {
  extractCveIds,
  normalizeConfidence,
  normalizeSeverity,
} from '../core/findings.js';

// Trivy also has a license scanner, but this adapter does not parse its output,
// so it is rejected instead of silently dropping findings.
const ALLOWED_SCANNERS = ['vuln', 'misconfig', 'secret'] as const;

function validScanners(value: string): string {
  const parts = value.split(',').map((part) => part.trim());
  if (parts.length === 0 || parts.some((part) => !ALLOWED_SCANNERS.includes(part as (typeof ALLOWED_SCANNERS)[number]))) {
    throw new Error(`Profile option scanners must be a comma-separated list of: ${ALLOWED_SCANNERS.join(', ')}`);
  }
  return [...new Set(parts)].join(',');
}

function trivyReferences(value: unknown): string[] {
  return extractUrls(value);
}

export class TrivyAdapter implements ToolAdapter {
  readonly metadata: ToolMetadata = {
    name: 'trivy',
    displayName: 'Trivy',
    license: 'Apache-2.0',
    repository: 'https://github.com/aquasecurity/trivy',
    binary: 'trivy',
    capabilities: ['sca', 'container', 'sbom'],
    targetKinds: ['path', 'image'],
    interfaceDescription:
      'trivy fs/image with JSON output; trivy fs --format cyclonedx for SBOM generation',
    retainsArtifact: true,
    limits: [
      'Vulnerability data depends on the Trivy database cache or network access.',
      'SBOM mode generates a CycloneDX artifact and produces no findings.',
      'The adapter does not scan remote repositories or Kubernetes clusters directly.',
    ],
  };

  readonly targetKinds: readonly TargetKind[] = ['path', 'image'];

  buildInvocation(context: InvocationContext): ToolInvocation {
    const mode = getEnumOption(context.options, 'mode', ['fs', 'image', 'sbom'] as const);
    if (mode === 'image' && context.job.targetKind !== 'image') {
      throw new Error('Trivy image mode requires an image target');
    }
    if ((mode === 'fs' || mode === 'sbom') && context.job.targetKind !== 'path') {
      throw new Error('Trivy filesystem mode requires a path target');
    }

    if (mode === 'sbom') {
      const format = getEnumOption(context.options, 'format', ['cyclonedx'] as const, 'cyclonedx');
      const reportFile = path.join(context.workDir, 'sbom.cdx.json');
      return {
        mode: 'process',
        command: 'trivy',
        args: ['fs', '--format', format, '--output', reportFile, '--exit-code', '0', '--disable-telemetry', context.target],
        output: 'file',
        reportFile,
        acceptedExitCodes: [0],
        artifact: {
          file: reportFile,
          name: 'sbom.cdx.json',
          mediaType: 'application/vnd.cyclonedx+json',
        },
      };
    }

    const scanners = validScanners(
      getStringOption(context.options, 'scanners', mode === 'image' ? 'vuln' : 'vuln,misconfig,secret'),
    );
    const reportFile = path.join(context.workDir, 'trivy.json');
    return {
      mode: 'process',
      command: 'trivy',
      args: [
        mode,
        '--scanners',
        scanners,
        '--format',
        'json',
        '--output',
        reportFile,
        '--exit-code',
        '0',
        '--disable-telemetry',
        context.target,
      ],
      output: 'file',
      reportFile,
      acceptedExitCodes: [0],
    };
  }

  parse(context: ParseContext): FindingDraft[] {
    const mode = getEnumOption(context.options, 'mode', ['fs', 'image', 'sbom'] as const);
    const data = ensureObject(context.rawOutput, 'Trivy');

    if (mode === 'sbom') {
      if (asString(data.bomFormat) !== 'CycloneDX') {
        throw new Error('Trivy SBOM output is not CycloneDX');
      }
      return [];
    }

    if (data.Results === undefined || data.Results === null) {
      if (data.SchemaVersion !== undefined) {
        return [];
      }
      throw new Error('Trivy report is missing the Results field');
    }
    if (!Array.isArray(data.Results)) {
      throw new Error('Trivy Results field is not an array');
    }

    const findings: FindingDraft[] = [];
    for (const entry of data.Results) {
      const result = asRecord(entry);
      const target = asString(result.Target, context.job.target);
      const targetClass = asString(result.Class);
      const targetType = asString(result.Type);

      const vulnerabilities = Array.isArray(result.Vulnerabilities) ? result.Vulnerabilities : [];
      for (const item of vulnerabilities) {
        const vuln = asRecord(item);
        const vulnerabilityId = asString(vuln.VulnerabilityID, 'TRIVY-UNKNOWN');
        const packageName = asString(vuln.PkgName, 'unknown-package');
        const installedVersion = asString(vuln.InstalledVersion, 'unknown');
        const fixedVersion = asString(vuln.FixedVersion).trim();
        const title = asString(vuln.Title, vulnerabilityId).trim() || vulnerabilityId;
        const description = asString(vuln.Description).trim() || `${vulnerabilityId} affects ${packageName} ${installedVersion}.`;
        const cves = extractCveIds([vulnerabilityId, ...(Array.isArray(vuln.VendorIDs) ? vuln.VendorIDs : [])]);

        findings.push({
          tool: 'trivy',
          ruleId: `trivy-vuln:${vulnerabilityId}:${packageName}`,
          title,
          description,
          cwe: [],
          cve: cves,
          asset: context.job.target,
          file: target || undefined,
          severity: normalizeSeverity(vuln.Severity),
          confidence: 'high',
          evidence: {
            vulnerabilityId,
            packageName,
            installedVersion,
            fixedVersion: fixedVersion || null,
            target,
            targetClass: targetClass || null,
            targetType: targetType || null,
            status: asString(vuln.Status) || null,
            primaryUrl: asString(vuln.PrimaryURL) || null,
          },
          detectedAt: context.now.toISOString(),
          remediation: fixedVersion
            ? `Upgrade ${packageName} from ${installedVersion} to ${fixedVersion} or a later fixed version.`
            : `No fixed version is listed for ${vulnerabilityId} in ${packageName}. Apply available mitigations and track the advisory.`,
          verificationStatus: 'unverified',
          references: trivyReferences([vuln.PrimaryURL, vuln.References, vuln.VendorIDs]),
          dedupeHint: `${vulnerabilityId}|${packageName}|${installedVersion}`,
        });
      }

      const misconfigurations = Array.isArray(result.Misconfigurations) ? result.Misconfigurations : [];
      for (const item of misconfigurations) {
        const misconfig = asRecord(item);
        const id = asString(misconfig.ID, 'TRIVY-MISCONFIG');
        const avdId = asString(misconfig.AVDID);
        const cause = asRecord(misconfig.CauseMetadata);
        const startLine = asPositiveLine(cause.StartLine);
        const title = asString(misconfig.Title, id).trim() || id;
        const message = asString(misconfig.Message, title).trim();
        const resolution = asString(misconfig.Resolution).trim();

        findings.push({
          tool: 'trivy',
          ruleId: `trivy-misconfig:${id}`,
          title,
          description: message,
          cwe: [],
          cve: [],
          asset: context.job.target,
          file: target || undefined,
          line: startLine,
          severity: normalizeSeverity(misconfig.Severity),
          confidence: 'medium',
          evidence: {
            id,
            avdId: avdId || null,
            message,
            resolution: resolution || null,
            status: asString(misconfig.Status) || null,
            target,
            targetClass: targetClass || null,
          },
          detectedAt: context.now.toISOString(),
          remediation: resolution || 'Review the misconfiguration and apply the recommended hardening.',
          verificationStatus: 'unverified',
          references: trivyReferences([misconfig.PrimaryURL, misconfig.References]),
          dedupeHint: `${id}|${target}|${startLine ?? 0}`,
        });
      }

      const secrets = Array.isArray(result.Secrets) ? result.Secrets : [];
      for (const item of secrets) {
        const secret = asRecord(item);
        const ruleId = asString(secret.RuleID, 'trivy-secret');
        const title = asString(secret.Title, ruleId).trim() || ruleId;
        const startLine = asPositiveLine(secret.StartLine);
        const endLine = asPositiveLine(secret.EndLine);
        const category = asString(secret.Category) || 'Secret';
        findings.push({
          tool: 'trivy',
          ruleId: `trivy-secret:${ruleId}`,
          title,
          description: `${category} found by Trivy secret scanner. The value is not stored.`,
          cwe: [],
          cve: [],
          asset: context.job.target,
          file: target || undefined,
          line: startLine,
          severity: normalizeSeverity(secret.Severity),
          confidence: normalizeConfidence('high'),
          evidence: {
            ruleId,
            category,
            target,
            startLine: startLine ?? null,
            endLine: endLine ?? null,
            matchStored: false,
          },
          detectedAt: context.now.toISOString(),
          remediation:
            'Remove the secret from the file, revoke and rotate it, and load it from a secret manager.',
          verificationStatus: 'unverified',
          references: ['https://github.com/aquasecurity/trivy'],
          dedupeHint: `${ruleId}|${target}|${startLine ?? 0}|${endLine ?? 0}`,
        });
      }
    }

    return findings;
  }
}
