import path from 'node:path';
import type { Confidence, FindingDraft, Severity, TargetKind, ToolMetadata } from '../core/types.js';
import {
  asNumber,
  asRecord,
  asString,
  ensureObject,
  extractUrls,
  getIntegerOption,
  stripHtml,
  type InvocationContext,
  type ParseContext,
  type ToolAdapter,
  type ToolInvocation,
} from './base.js';
import { normalizeConfidence, normalizeSeverity } from '../core/findings.js';
import { sanitizeText } from '../core/redaction.js';

const RISK_CODES: Record<string, Severity> = {
  '0': 'info',
  '1': 'low',
  '2': 'medium',
  '3': 'high',
};

const CONFIDENCE_CODES: Record<string, Confidence> = {
  '0': 'unknown',
  '1': 'low',
  '2': 'medium',
  '3': 'high',
  '4': 'high',
};

function parseCwe(value: unknown): string[] {
  const numeric = asNumber(value);
  if (numeric !== undefined && Number.isInteger(numeric) && numeric > 0) {
    return [`CWE-${numeric}`];
  }
  const text = asString(value);
  const matches = [...text.matchAll(/CWE-(\d+)/gi)];
  return matches.flatMap((match) => (match[1] ? [`CWE-${Number(match[1])}`] : []));
}

export class ZapAdapter implements ToolAdapter {
  readonly metadata: ToolMetadata = {
    name: 'zap',
    displayName: 'OWASP ZAP (baseline)',
    license: 'Apache-2.0',
    repository: 'https://github.com/zaproxy/zaproxy',
    binary: 'zap-baseline.py',
    capabilities: ['dast'],
    targetKinds: ['url'],
    interfaceDescription: 'zap-baseline.py -t <url> -J <report.json> -m <minutes> -I',
    retainsArtifact: false,
    limits: [
      'Baseline scan is passive. It does not run active attacks.',
      'It does not perform a general rate-limit test.',
      'Authenticated scans require a ZAP context and are not configured by this adapter.',
      'Header, CORS, TLS, cookie, authentication, CSRF, and rate-limit coverage is limited to the ZAP passive rules that fire.',
    ],
  };

  readonly targetKinds: readonly TargetKind[] = ['url'];

  buildInvocation(context: InvocationContext): ToolInvocation {
    const minutes = getIntegerOption(context.options, 'minutes', 1, 1, 10);
    const reportFile = path.join(context.workDir, 'zap-report.json');
    return {
      mode: 'process',
      command: 'zap-baseline.py',
      args: ['-t', context.target, '-J', reportFile, '-m', String(minutes), '-I'],
      output: 'file',
      reportFile,
      acceptedExitCodes: [0, 1, 2],
    };
  }

  parse(context: ParseContext): FindingDraft[] {
    const data = ensureObject(context.rawOutput, 'ZAP');
    if (!Array.isArray(data.site)) {
      throw new Error('ZAP report is missing the site array');
    }
    const findings: FindingDraft[] = [];

    for (const siteEntry of data.site) {
      const site = asRecord(siteEntry);
      const siteName = asString(site['@name'], context.job.target);
      const alerts = Array.isArray(site.alerts) ? site.alerts : [];
      for (const alertEntry of alerts) {
        const alert = asRecord(alertEntry);
        const pluginId = asString(alert.pluginid, 'zap-alert');
        const alertRef = asString(alert.alertRef, pluginId);
        const name = asString(alert.alert, asString(alert.name, `ZAP alert ${pluginId}`));
        const riskCode = asString(alert.riskcode);
        const confidenceRaw = alert.confidence;
        const confidence =
          typeof confidenceRaw === 'string' && CONFIDENCE_CODES[confidenceRaw]
            ? CONFIDENCE_CODES[confidenceRaw]
            : normalizeConfidence(confidenceRaw);
        const riskdesc = asString(alert.riskdesc);
        const description = stripHtml(asString(alert.desc));
        const solution = stripHtml(asString(alert.solution));
        const references = extractUrls(alert.reference);
        const cwe = parseCwe(alert.cweid);
        const instances = Array.isArray(alert.instances) ? alert.instances : [];
        const safeInstances = instances.slice(0, 10).map((instanceEntry) => {
          const instance = asRecord(instanceEntry);
          const evidenceText = asString(instance.evidence);
          const otherInfo = asString(instance.otherinfo);
          return {
            uri: asString(instance.uri) ? sanitizeText(asString(instance.uri), 2000) : null,
            method: asString(instance.method) || null,
            param: asString(instance.param) || null,
            evidence: evidenceText ? sanitizeText(evidenceText, 1000) : null,
            otherInfo: otherInfo ? sanitizeText(otherInfo, 1000) : null,
          };
        });
        const first = asRecord(instances[0]);
        const firstUri = asString(first.uri);
        const endpoint = firstUri ? sanitizeText(firstUri, 2000) : undefined;

        const evidence: Record<string, unknown> = {
          pluginId,
          alertRef,
          riskDesc: riskdesc || null,
          confidenceRaw: confidenceRaw !== undefined ? String(confidenceRaw) : null,
          instanceCount: instances.length,
          instances: safeInstances,
        };

        findings.push({
          tool: 'zap',
          ruleId: `zap:${alertRef}`,
          title: name,
          description: description || `ZAP alert ${pluginId}: ${name}`,
          cwe,
          cve: [],
          asset: siteName,
          endpoint,
          severity: RISK_CODES[riskCode] ?? normalizeSeverity(riskCode),
          confidence,
          evidence,
          detectedAt: context.now.toISOString(),
          remediation:
            solution || 'Review the ZAP alert guidance and harden the web application configuration.',
          verificationStatus: 'unverified',
          references,
        });
      }
    }

    return findings;
  }
}
