import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { CrowdSecAdapter } from '../src/adapters/crowdsec.js';
import { FalcoAdapter } from '../src/adapters/falco.js';
import { GitleaksAdapter } from '../src/adapters/gitleaks.js';
import { SemgrepAdapter } from '../src/adapters/semgrep.js';
import { TrivyAdapter } from '../src/adapters/trivy.js';
import { TruffleHogAdapter } from '../src/adapters/trufflehog.js';
import { WazuhAdapter } from '../src/adapters/wazuh.js';
import { ZapAdapter } from '../src/adapters/zap.js';
import type { ParseContext, ToolAdapter } from '../src/adapters/base.js';
import { KnowledgeBase } from '../src/knowledge/knowledge-base.js';
import { makeJob } from './helpers.js';

const fixturesDir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');
const knowledge = KnowledgeBase.loadDefault();

function fixture(name: string): string {
  return fs.readFileSync(path.join(fixturesDir, name), 'utf8');
}

function context(adapter: ToolAdapter, rawOutput: string, overrides: Partial<ParseContext> = {}): ParseContext {
  const target = overrides.target ?? '/workspace/project';
  const job = makeJob({
    tool: adapter.metadata.name,
    target,
    targetKind: adapter.targetKinds[0],
    options: overrides.options ?? {},
  });
  return {
    job,
    target,
    options: overrides.options ?? {},
    rawOutput,
    now: new Date('2026-01-01T00:00:00.000Z'),
    knowledge,
    ...overrides,
  };
}

test('all scan adapters declare metadata and parser requirements', () => {
  const adapters: ToolAdapter[] = [
    new SemgrepAdapter(),
    new TrivyAdapter(),
    new GitleaksAdapter(),
    new TruffleHogAdapter(),
    new ZapAdapter(),
    new WazuhAdapter(),
    new CrowdSecAdapter(),
    new FalcoAdapter(),
  ];
  for (const adapter of adapters) {
    assert.ok(adapter.metadata.license.length > 0, adapter.metadata.name);
    assert.ok(adapter.metadata.repository.startsWith('https://github.com/'), adapter.metadata.name);
    assert.ok(adapter.metadata.limits.length > 0, adapter.metadata.name);
    assert.ok(adapter.targetKinds.length > 0, adapter.metadata.name);
  }
  assert.equal(knowledge.asvs.size(), 345);
  assert.equal(knowledge.asvs.requirementsForCwes(['CWE-89'])[0], 'V1.2.4');
  assert.deepEqual(knowledge.asvs.requirementsForCwes(['CWE-79']), ['V3.2.3']);
});

test('Semgrep adapter parses SAST results, enriches ASVS, and redacts snippets', () => {
  const adapter = new SemgrepAdapter();
  const findings = adapter.parse(context(adapter, fixture('semgrep.json'), { options: { config: 'p/default' } }));
  assert.equal(findings.length, 2);

  const sql = findings[0];
  assert.ok(sql);
  assert.equal(sql.tool, 'semgrep');
  assert.equal(sql.ruleId, 'javascript.express.security.audit.express-sqli');
  assert.equal(sql.severity, 'high');
  assert.equal(sql.confidence, 'high');
  assert.deepEqual(sql.cwe, ['CWE-89']);
  assert.equal(sql.file, 'src/users.ts');
  assert.equal(sql.line, 42);
  assert.equal(sql.verificationStatus, 'unverified');
  assert.match(sql.remediation, /db\.query/);
  assert.ok(sql.references.includes('https://owasp.org/www-community/attacks/SQL_Injection'));
  const snippet = String(sql.evidence.snippet);
  assert.ok(!snippet.includes('hunter2'));
  assert.match(snippet, /\[REDACTED\]/);

  const weakRandom = findings[1];
  assert.ok(weakRandom);
  assert.equal(weakRandom.severity, 'medium');
  assert.equal(weakRandom.confidence, 'medium');
  assert.deepEqual(weakRandom.cwe, ['CWE-330']);
});

test('Trivy adapter parses vulnerabilities, misconfigurations, and secrets without storing secret values', () => {
  const adapter = new TrivyAdapter();
  const findings = adapter.parse(context(adapter, fixture('trivy.json'), { options: { mode: 'fs' } }));
  assert.equal(findings.length, 3);

  const vulnerability = findings.find((finding) => finding.ruleId.startsWith('trivy-vuln:'));
  assert.ok(vulnerability);
  assert.equal(vulnerability.severity, 'critical');
  assert.equal(vulnerability.cve[0], 'CVE-2024-0001');
  assert.equal(vulnerability.file, 'package-lock.json');
  assert.equal(vulnerability.evidence.fixedVersion, '4.17.21');
  assert.match(vulnerability.remediation, /Upgrade lodash/);

  const misconfiguration = findings.find((finding) => finding.ruleId.startsWith('trivy-misconfig:'));
  assert.ok(misconfiguration);
  assert.equal(misconfiguration.severity, 'medium');
  assert.equal(misconfiguration.line, 3);
  assert.equal(misconfiguration.title, 'Image user should not be root');

  const secret = findings.find((finding) => finding.ruleId.startsWith('trivy-secret:'));
  assert.ok(secret);
  assert.equal(secret.severity, 'critical');
  assert.equal(secret.line, 12);
  const serialized = JSON.stringify(findings);
  assert.ok(!serialized.includes('AKIAIOSFODNN7EXAMPLE'));
  assert.equal(secret.evidence.matchStored, false);
});

test('Trivy SBOM mode validates CycloneDX and returns no findings', () => {
  const adapter = new TrivyAdapter();
  const sbom = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [] });
  const ctx = context(adapter, sbom, { options: { mode: 'sbom' } });
  assert.deepEqual(adapter.parse(ctx), []);
  assert.throws(
    () => adapter.parse(context(adapter, JSON.stringify({ SchemaVersion: 2 }), { options: { mode: 'sbom' } })),
    /not CycloneDX/,
  );
});

test('Gitleaks adapter stores rule and location metadata only', () => {
  const adapter = new GitleaksAdapter();
  const findings = adapter.parse(context(adapter, fixture('gitleaks.json'), { options: { mode: 'git' } }));
  assert.equal(findings.length, 1);
  const finding = findings[0];
  assert.ok(finding);
  assert.equal(finding.ruleId, 'aws-access-token');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.confidence, 'high');
  assert.equal(finding.file, 'config/env.ts');
  assert.equal(finding.line, 3);
  assert.equal(finding.verificationStatus, 'unverified');
  assert.equal(finding.dedupeHint, 'abc123def456:config/env.ts:aws-access-token:3');
  assert.match(finding.detectedAt, /^2024-02-03T04:05:06/);
  const serialized = JSON.stringify(finding);
  assert.ok(!serialized.includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!serialized.includes('AWS_KEY'));
  assert.ok(!serialized.includes('Test Developer'));
});

test('TruffleHog adapter uses verification honestly and drops raw values', () => {
  const adapter = new TruffleHogAdapter();
  const ctx = context(adapter, fixture('trufflehog.jsonl'), {
    options: { scope: 'git', results: 'verified,unknown,unverified' },
  });
  const findings = adapter.parse(ctx);
  assert.equal(findings.length, 2);

  const verified = findings[0];
  assert.ok(verified);
  assert.equal(verified.severity, 'high');
  assert.equal(verified.confidence, 'high');
  assert.equal(verified.verificationStatus, 'tool_verified');
  assert.equal(verified.file, 'src/config.ts');
  assert.equal(verified.line, 9);
  assert.match(verified.title, /verified/);

  const unverified = findings[1];
  assert.ok(unverified);
  assert.equal(unverified.severity, 'medium');
  assert.equal(unverified.verificationStatus, 'unverified');
  assert.equal(unverified.file, 'config/keys.txt');

  const serialized = JSON.stringify(findings);
  assert.ok(!serialized.includes('SUPER_SECRET_RAW_VALUE_DO_NOT_STORE'));
  assert.ok(!serialized.includes('PRIVATE_KEY_RAW_VALUE_DO_NOT_STORE'));
  assert.ok(!serialized.includes('SUPER_SECRET_RAW_***'));
});

test('ZAP adapter parses baseline alerts and redacts instance context', () => {
  const adapter = new ZapAdapter();
  const findings = adapter.parse(
    context(adapter, fixture('zap.json'), {
      target: 'https://example.test',
      options: { minutes: 1 },
    }),
  );
  assert.equal(findings.length, 2);

  const clickjacking = findings[0];
  assert.ok(clickjacking);
  assert.equal(clickjacking.asset, 'https://example.test');
  assert.equal(clickjacking.endpoint, 'https://example.test/login');
  assert.equal(clickjacking.severity, 'medium');
  assert.equal(clickjacking.confidence, 'medium');
  assert.deepEqual(clickjacking.cwe, ['CWE-1021']);
  assert.ok(!clickjacking.description.includes('<p>'));
  assert.match(clickjacking.remediation, /X-Frame-Options/);
  assert.ok(!JSON.stringify(clickjacking).includes('abc123'));

  const xss = findings[1];
  assert.ok(xss);
  assert.equal(xss.severity, 'high');
  assert.equal(xss.confidence, 'high');
  assert.deepEqual(xss.cwe, ['CWE-79']);
});

test('Wazuh adapter maps rule levels and redacts credentials from logs and data', () => {
  const adapter = new WazuhAdapter();
  const findings = adapter.parse(
    context(adapter, fixture('wazuh.jsonl'), { target: '/var/ossec/logs/alerts/alerts.json', options: { maxLines: 10 } }),
  );
  assert.equal(findings.length, 2);

  const critical = findings[0];
  assert.ok(critical);
  assert.equal(critical.severity, 'critical');
  assert.equal(critical.asset, 'web-01');
  assert.equal(critical.ruleId, 'wazuh:100201');
  assert.equal(critical.file, '/var/log/auth.log');
  assert.equal(critical.dedupeHint, '1709287200.12345');
  assert.match(String(critical.evidence.fullLog), /password=\[REDACTED\]/);

  const medium = findings[1];
  assert.ok(medium);
  assert.equal(medium.severity, 'medium');
  assert.equal(medium.asset, 'db-01');
  assert.ok(!JSON.stringify(findings).includes('supersecret'));
});

test('CrowdSec adapter uses decision presence for severity and extracts source IPs', () => {
  const adapter = new CrowdSecAdapter();
  const findings = adapter.parse(
    context(adapter, fixture('crowdsec.json'), { target: 'local', options: { limit: 10, since: '24h' } }),
  );
  assert.equal(findings.length, 2);
  const banned = findings[0];
  assert.ok(banned);
  assert.equal(banned.asset, '203.0.113.9');
  assert.equal(banned.severity, 'high');
  assert.equal(banned.evidence.alertId, '123');
  assert.equal((banned.evidence.decisions as unknown[]).length, 1);

  const observed = findings[1];
  assert.ok(observed);
  assert.equal(observed.asset, '198.51.100.7');
  assert.equal(observed.severity, 'medium');
});

test('Falco adapter maps priority, includes limited output fields, and redacts command lines', () => {
  const adapter = new FalcoAdapter();
  const findings = adapter.parse(
    context(adapter, fixture('falco.jsonl'), { target: '/var/log/falco.json', options: { maxLines: 10 } }),
  );
  assert.equal(findings.length, 2);

  const critical = findings[0];
  assert.ok(critical);
  assert.equal(critical.severity, 'critical');
  assert.equal(critical.asset, 'node-1/web-7f9');
  assert.equal(critical.endpoint, 'container:abc123');
  const fields = critical.evidence.outputFields as Record<string, unknown>;
  assert.equal(fields['proc.name'], 'sh');
  assert.match(String(fields['proc.cmdline']), /password=\[REDACTED\]/);
  assert.ok(!JSON.stringify(findings).includes('supersecret'));

  const warning = findings[1];
  assert.ok(warning);
  assert.equal(warning.severity, 'medium');
  assert.equal(warning.asset, 'node-2');
});

test('adapters build invocations with the verified external commands and flags', () => {
  const workDir = '/tmp/cdp-work';
  const invocation = (adapter: ToolAdapter, target = '/workspace/project', targetKind = adapter.targetKinds[0], options: Record<string, unknown> = {}) =>
    adapter.buildInvocation({
      job: makeJob({ tool: adapter.metadata.name, target, targetKind, options }),
      target,
      options,
      workDir,
    });

  const semgrep = invocation(new SemgrepAdapter(), '/workspace/project', 'path', { config: 'p/default' });
  assert.equal(semgrep.mode, 'process');
  if (semgrep.mode === 'process') {
    assert.equal(semgrep.command, 'semgrep');
    assert.deepEqual(semgrep.args.slice(0, 3), ['scan', '--config', 'p/default']);
    assert.ok(semgrep.args.includes('--metrics=off'));
  }

  const trivy = invocation(new TrivyAdapter(), '/workspace/project', 'path', { mode: 'fs', scanners: 'vuln,secret' });
  assert.equal(trivy.mode, 'process');
  if (trivy.mode === 'process') {
    assert.equal(trivy.command, 'trivy');
    assert.equal(trivy.args[0], 'fs');
    assert.ok(trivy.args.includes('vuln,secret'));
    assert.ok(trivy.args.includes('--exit-code'));
  }

  const sbom = invocation(new TrivyAdapter(), '/workspace/project', 'path', { mode: 'sbom', format: 'cyclonedx' });
  if (sbom.mode === 'process') {
    assert.deepEqual(sbom.args.slice(0, 3), ['fs', '--format', 'cyclonedx']);
    assert.equal(sbom.artifact?.mediaType, 'application/vnd.cyclonedx+json');
  }

  const gitleaks = invocation(new GitleaksAdapter(), '/workspace/project', 'git', { mode: 'staged' });
  if (gitleaks.mode === 'process') {
    assert.equal(gitleaks.command, 'gitleaks');
    assert.deepEqual(gitleaks.args.slice(0, 3), ['git', '--pre-commit', '--staged']);
    assert.ok(gitleaks.args.includes('--redact'));
    assert.ok(gitleaks.args.includes('--no-banner'));
  }

  const trufflehog = invocation(new TruffleHogAdapter(), '/workspace/project', 'git', {
    scope: 'git',
    results: 'verified,unverified',
  });
  if (trufflehog.mode === 'process') {
    assert.equal(trufflehog.command, 'trufflehog');
    assert.equal(trufflehog.output, 'stdout');
    assert.deepEqual(trufflehog.args.slice(0, 2), ['git', 'file:///workspace/project']);
    assert.ok(trufflehog.args.includes('--json'));
    assert.ok(trufflehog.args.includes('--no-update'));
  }

  const zap = invocation(new ZapAdapter(), 'https://example.test', 'url', { minutes: 2 });
  if (zap.mode === 'process') {
    assert.equal(zap.command, 'zap-baseline.py');
    assert.deepEqual(zap.args.slice(0, 2), ['-t', 'https://example.test']);
    assert.ok(zap.args.includes('-J'));
    assert.ok(zap.args.includes('-I'));
  }

  const wazuh = invocation(new WazuhAdapter(), '/var/ossec/logs/alerts/alerts.json', 'file', {});
  assert.deepEqual(wazuh, { mode: 'read-file', file: '/var/ossec/logs/alerts/alerts.json' });

  const crowdsec = invocation(new CrowdSecAdapter(), 'local', 'none', { limit: 25, since: '24h' });
  if (crowdsec.mode === 'process') {
    assert.equal(crowdsec.command, 'cscli');
    assert.deepEqual(crowdsec.args, ['alerts', 'list', '--output', 'json', '--limit', '25', '--since', '24h']);
  }

  const falco = invocation(new FalcoAdapter(), '/var/log/falco.json', 'file', {});
  assert.deepEqual(falco, { mode: 'read-file', file: '/var/log/falco.json' });

  assert.throws(
    () => invocation(new TrivyAdapter(), '/workspace/project', 'path', { mode: 'fs', scanners: 'license' }),
    /scanners/,
    'unsupported Trivy scanners must not be accepted and dropped',
  );
  assert.throws(
    () => invocation(new GitleaksAdapter(), '/workspace/project', 'path', { mode: 'staged' }),
    /git target/,
  );
  assert.throws(
    () => invocation(new CrowdSecAdapter(), 'local', 'none', { since: 'tomorrow' }),
    /since must look like/,
  );

  const previousSemgrepConfig = process.env.SEMGREP_CONFIG;
  try {
    delete process.env.SEMGREP_CONFIG;
    const semgrepDefault = invocation(new SemgrepAdapter(), '/workspace/project', 'path', {});
    if (semgrepDefault.mode === 'process') {
      assert.deepEqual(semgrepDefault.args.slice(0, 3), ['scan', '--config', 'p/default']);
    }
    process.env.SEMGREP_CONFIG = '/opt/reviewed/semgrep.yml';
    const semgrepEnv = invocation(new SemgrepAdapter(), '/workspace/project', 'path', {});
    if (semgrepEnv.mode === 'process') {
      assert.deepEqual(semgrepEnv.args.slice(0, 3), ['scan', '--config', '/opt/reviewed/semgrep.yml']);
    }
    const semgrepProfile = invocation(new SemgrepAdapter(), '/workspace/project', 'path', {
      config: '/opt/profile/semgrep.yml',
    });
    if (semgrepProfile.mode === 'process') {
      assert.deepEqual(semgrepProfile.args.slice(0, 3), ['scan', '--config', '/opt/profile/semgrep.yml']);
    }
    const semgrepInjectedEnv = new SemgrepAdapter().buildInvocation({
      job: makeJob({ tool: 'semgrep', target: '/workspace/project', targetKind: 'path', options: {} }),
      target: '/workspace/project',
      options: {},
      workDir,
      env: { SEMGREP_CONFIG: '/opt/injected/semgrep.yml' },
    });
    if (semgrepInjectedEnv.mode === 'process') {
      assert.deepEqual(semgrepInjectedEnv.args.slice(0, 3), ['scan', '--config', '/opt/injected/semgrep.yml']);
    }
  } finally {
    if (previousSemgrepConfig === undefined) {
      delete process.env.SEMGREP_CONFIG;
    } else {
      process.env.SEMGREP_CONFIG = previousSemgrepConfig;
    }
  }

  // TruffleHog file:// URL encodes spaces and special path characters.
  const truffleEncoded = invocation(new TruffleHogAdapter(), '/workspace/my repo#1', 'git', {
    scope: 'git',
    results: 'verified',
  });
  if (truffleEncoded.mode === 'process') {
    assert.equal(truffleEncoded.args[1], 'file:///workspace/my%20repo%231');
  }

  // ZAP numeric confidence codes and Trivy vuln.References / line=0 handling.
  const zapNumeric = new ZapAdapter().parse(
    context(
      new ZapAdapter(),
      JSON.stringify({
        site: [
          {
            '@name': 'https://example.test',
            alerts: [
              {
                pluginid: '10000',
                alert: 'Numeric confidence alert',
                riskcode: 2,
                confidence: 3,
                desc: 'Test',
                instances: [],
              },
            ],
          },
        ],
      }),
    ),
  );
  assert.equal(zapNumeric[0]?.severity, 'medium');
  assert.equal(zapNumeric[0]?.confidence, 'high');

  const trivyZeroLine = new TrivyAdapter().parse(
    context(
      new TrivyAdapter(),
      JSON.stringify({
        Results: [
          {
            Target: 'Dockerfile',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2025-1234',
                PkgName: 'openssl',
                InstalledVersion: '1.0',
                Severity: 'HIGH',
                References: ['https://avd.aquasec.com/nvd/cve-2025-1234'],
              },
            ],
            Misconfigurations: [
              { ID: 'DS001', Severity: 'MEDIUM', CauseMetadata: { StartLine: 0 } },
            ],
          },
        ],
      }),
      { options: { mode: 'fs' } },
    ),
  );
  assert.ok(trivyZeroLine[0]?.references.includes('https://avd.aquasec.com/nvd/cve-2025-1234'));
  assert.equal(trivyZeroLine[1]?.line, undefined);
});
