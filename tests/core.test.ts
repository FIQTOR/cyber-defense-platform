import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { normalizeSeverity, buildFinding, normalizeConfidence, extractCweIds, extractCveIds } from '../src/core/findings.js';
import { loadConfig } from '../src/core/config.js';
import { AppError } from '../src/core/errors.js';
import { redactText, sanitizeEvidence, sanitizeText, stripControlCharacters } from '../src/core/redaction.js';
import { falcoSeverity } from '../src/adapters/falco.js';
import { wazuhSeverity } from '../src/adapters/wazuh.js';
import { validateTarget } from '../src/engine/targets.js';
import { KnowledgeBase } from '../src/knowledge/knowledge-base.js';
import { makeConfig, makeDraft, makeTempDir } from './helpers.js';

test('redaction removes common secret shapes and control characters', () => {
  const inputs = [
    'password=hunter2',
    'Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789',
    'https://user:pass@example.test/path?token=secretvalue&x=1',
    'key is AKIAIOSFODNN7EXAMPLE',
    'token=ghp_1234567890abcdefghijklmnop',
    '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----',
  ];
  for (const input of inputs) {
    const redacted = redactText(input);
    assert.match(redacted, /\[REDACTED\]/, input);
  }
  assert.ok(!redactText(inputs[0]!).includes('hunter2'));
  assert.ok(!redactText(inputs[1]!).includes('abcdefghijklmnopqrstuvwxyz'));
  assert.ok(!redactText(inputs[2]!).includes('pass@'));
  assert.ok(!redactText(inputs[2]!).includes('secretvalue'));
  assert.ok(!redactText(inputs[3]!).includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!redactText(inputs[4]!).includes('ghp_1234567890'));
  assert.ok(!redactText(inputs[5]!).includes('MIIEowIBAAKCAQEA'));
  assert.equal(redactText('a'.repeat(100), 10), `${'a'.repeat(10)}…[truncated]`);
  assert.equal(redactText('password=supersecret'), 'password=[REDACTED]');
  assert.equal(redactText('password=[REDACTED]'), 'password=[REDACTED]');
  assert.equal(redactText('login password=supersecret ok'), 'login password=[REDACTED] ok');
  assert.equal(redactText('login password=supersecret ok', 4000), 'login password=[REDACTED] ok');
  assert.equal(redactText('password="correct horse battery staple"'), 'password="[REDACTED]"');
  assert.equal(redactText("client_secret: 'two words here'"), 'client_secret: \'[REDACTED]\'');
  const jsonSecret = '{"password": "my secret passphrase", "user": "alice"}';
  assert.ok(!redactText(jsonSecret).includes('my secret passphrase'));
  assert.ok(redactText(jsonSecret).includes('"user": "alice"'));
  const escapedQuoteSecret = '{"password": "part one \\" hidden part two"}';
  assert.ok(!redactText(escapedQuoteSecret).includes('hidden part two'));
  for (const input of [
    ...inputs,
    jsonSecret,
    'password="correct horse battery staple"',
    escapedQuoteSecret,
  ]) {
    const once = redactText(input);
    assert.equal(redactText(once), once, `redaction must be idempotent: ${input}`);
  }
  assert.equal(stripControlCharacters('a\u0000b\u001fc'), 'abc');
  assert.equal(sanitizeText('hello\nworld', 100), 'hello\nworld');

  // Non-HTTP URLs and expanded query secret params.
  const dbUrl = 'postgresql://cdp:dbpass123@db.internal:5432/cdp';
  assert.ok(!redactText(dbUrl).includes('dbpass123'));
  assert.ok(redactText(dbUrl).includes('postgresql://[REDACTED]@db.internal:5432/cdp'));
  const accessTokenUrl = 'https://example.test/cb?access_token=tok123&refresh_token=ref456&ok=1';
  assert.ok(!redactText(accessTokenUrl).includes('tok123'));
  assert.ok(!redactText(accessTokenUrl).includes('ref456'));
  assert.ok(redactText(accessTokenUrl).includes('ok=1'));
});

test('sanitizeEvidence removes sensitive keys, nested values, and bounds size', () => {
  const evidence = sanitizeEvidence({
    raw: 'RAW_SECRET',
    password: 123456,
    token: true,
    nested: {
      password: 987654,
      safe: 'ok',
      token: 'abc',
      authorization: { header: 'Bearer secret' },
      line: 'secret source line',
      location: { line: 42 },
    },
    fullLog: 'login password=supersecret succeeded',
    list: Array.from({ length: 40 }, (_, index) => `item-${index}`),
    deep: { a: { b: { c: { d: { e: 'too deep' } } } } },
  });
  assert.equal(evidence.raw, '[REDACTED]');
  assert.equal(evidence.password, '[REDACTED]');
  assert.equal(evidence.token, '[REDACTED]');
  const nested = evidence.nested as Record<string, unknown>;
  assert.equal(nested.password, '[REDACTED]');
  assert.equal(nested.safe, 'ok');
  assert.equal(nested.token, '[REDACTED]');
  assert.equal(nested.authorization, '[REDACTED]');
  assert.equal(nested.line, '[REDACTED]');
  assert.deepEqual(nested.location, { line: 42 });
  assert.ok(!String(evidence.fullLog).includes('supersecret'));
  assert.equal((evidence.list as unknown[]).length, 25);

  const withDateAndProto = sanitizeEvidence(
    JSON.parse('{"createdAt":"ok","__proto__":{"polluted":true}}') as Record<string, unknown>,
  );
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
  assert.equal(
    sanitizeEvidence({ ts: new Date('2026-01-01T00:00:00.000Z') }).ts,
    '2026-01-01T00:00:00.000Z',
  );
  assert.equal(withDateAndProto.createdAt, 'ok');
});

test('identifier and severity normalization helpers', () => {
  assert.deepEqual(extractCweIds(['CWE-89: SQLi', 'cwe-79', 'CWE-89']), ['CWE-79', 'CWE-89']);
  assert.deepEqual(extractCveIds('CVE-2024-12345 and cve-2023-0001'), ['CVE-2023-0001', 'CVE-2024-12345']);
  assert.equal(normalizeSeverity('ERROR'), 'high');
  assert.equal(normalizeSeverity('WARNING'), 'medium');
  assert.equal(normalizeSeverity('informational'), 'info');
  assert.equal(normalizeSeverity('unexpected'), 'unknown');
  assert.equal(normalizeConfidence('HIGH'), 'high');
  assert.equal(normalizeConfidence('certain'), 'high');
  assert.equal(normalizeConfidence('unknown-kind'), 'unknown');
  assert.equal(wazuhSeverity(12), 'critical');
  assert.equal(wazuhSeverity(8), 'high');
  assert.equal(wazuhSeverity(5), 'medium');
  assert.equal(wazuhSeverity(3), 'low');
  assert.equal(wazuhSeverity(0), 'info');
  assert.equal(wazuhSeverity(undefined), 'unknown');
  assert.equal(falcoSeverity('Emergency'), 'critical');
  assert.equal(falcoSeverity('Error'), 'high');
  assert.equal(falcoSeverity('Warning'), 'medium');
  assert.equal(falcoSeverity('Notice'), 'low');
  assert.equal(falcoSeverity('Debug'), 'info');
  assert.equal(falcoSeverity('Other'), 'unknown');
});

test('ASVS and Cheat Sheet enrichment adds references and keeps verification status', () => {
  const knowledge = KnowledgeBase.loadDefault();
  const draft = makeDraft({ cwe: ['CWE-89'], remediation: 'Use a parameterized query.' });
  const enriched = knowledge.enrich(draft);
  assert.deepEqual(enriched.asvs, ['V1.2.4']);
  assert.ok(enriched.draft.references.includes('https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html'));
  assert.ok(enriched.draft.references.includes('https://owasp.org/www-project-application-security-verification-standard/'));
  assert.match(enriched.draft.remediation, /Use a parameterized query/);
  assert.match(enriched.draft.remediation, /ASVS 5.0 requirements: V1\.2\.4/);
  assert.equal(enriched.draft.verificationStatus, 'unverified');
});

test('buildFinding validates input and creates stable fingerprints but unique IDs', () => {
  const context = {
    jobId: '11111111-1111-4111-8111-111111111111',
    profileId: 'test-profile',
    scopeKey: 'scope-key',
    now: new Date('2026-01-01T00:00:00.000Z'),
  };
  const draft = makeDraft({ cwe: ['cwe-89'], cve: ['cve-2024-0001'] });
  const first = buildFinding(draft, ['V1.2.4'], context);
  const second = buildFinding(draft, ['V1.2.4'], context);
  assert.notEqual(first.id, second.id);
  assert.equal(first.fingerprint, second.fingerprint);
  const orderedA = buildFinding(makeDraft({ cve: ['CVE-2024-9999', 'CVE-2023-0001'] }), [], context);
  const orderedB = buildFinding(makeDraft({ cve: ['CVE-2023-0001', 'CVE-2024-9999'] }), [], context);
  assert.equal(orderedA.correlationKey, orderedB.correlationKey);
  assert.equal(first.status, 'open');
  assert.equal(first.verificationStatus, 'unverified');
  assert.deepEqual(first.cwe, ['CWE-89']);
  assert.deepEqual(first.cve, ['CVE-2024-0001']);
  assert.equal(first.firstSeenAt, context.now.toISOString());

  const differentHint = buildFinding(makeDraft({ dedupeHint: 'event-2' }), [], context);
  assert.notEqual(first.fingerprint, differentHint.fingerprint);

  assert.throws(() => buildFinding(makeDraft({ detectedAt: 'not a date' }), [], context), /Invalid detectedAt/);
  assert.throws(() => buildFinding(makeDraft({ title: '' }), [], context), /title/);
  assert.throws(() => buildFinding(makeDraft({ line: 0 }), [], context), /positive integer/);
  assert.throws(
    () => buildFinding(makeDraft({ verificationStatus: 'confirmed' as never }), [], context),
    /Invalid verification status/,
  );
});

test('target validation rejects escapes, bad URLs, bad images, and non-Git repositories', () => {
  const root = makeTempDir();
  const workspace = path.join(root, 'workspace');
  const outside = path.join(root, 'outside');
  const project = path.join(workspace, 'project');
  fs.mkdirSync(project, { recursive: true });
  fs.mkdirSync(outside, { recursive: true });
  fs.writeFileSync(path.join(project, 'file.txt'), 'hello');
  const link = path.join(workspace, 'escape');
  fs.symlinkSync(outside, link);
  const config = { allowedRoots: [workspace], allowedHosts: ['example.test', '*.example.test'], allowedRegistries: ['ghcr.io'] };

  assert.equal(validateTarget('path', project, config).target, fs.realpathSync(project));
  assert.equal(
    validateTarget('path', project, { ...config, allowedRoots: [path.join(root, 'missing-root'), workspace] }).target,
    fs.realpathSync(project),
    'a missing sibling root must not disable existing roots',
  );
  assert.equal(validateTarget('file', path.join(project, 'file.txt'), config).targetKind, 'file');
  assert.deepEqual(validateTarget('none', undefined, config), { target: 'local', targetKind: 'none' });

  const expectCode = (fn: () => unknown, code: string) => {
    assert.throws(fn, (error: unknown) => error instanceof AppError && error.code === code);
  };
  expectCode(() => validateTarget('path', outside, config), 'TARGET_NOT_ALLOWED');
  expectCode(() => validateTarget('path', link, config), 'TARGET_NOT_ALLOWED');
  expectCode(() => validateTarget('path', 'relative/path', config), 'INVALID_TARGET');
  expectCode(() => validateTarget('path', path.join(workspace, 'missing'), config), 'TARGET_NOT_FOUND');
  expectCode(() => validateTarget('git', project, config), 'TARGET_NOT_GIT');
  fs.mkdirSync(path.join(project, '.git'));
  assert.equal(validateTarget('git', project, config).targetKind, 'git');

  assert.equal(validateTarget('url', 'https://example.test/app?x=1#frag', config).target, 'https://example.test/app?x=1');
  assert.equal(validateTarget('url', 'https://api.example.test/', config).targetKind, 'url');
  expectCode(() => validateTarget('url', 'https://evil.test/', config), 'TARGET_NOT_ALLOWED');
  expectCode(() => validateTarget('url', 'http://example.test.evil.test/', config), 'TARGET_NOT_ALLOWED');
  expectCode(() => validateTarget('url', 'ftp://example.test/', config), 'INVALID_TARGET');
  expectCode(() => validateTarget('url', 'https://user:pass@example.test/', config), 'INVALID_TARGET');
  expectCode(() => validateTarget('url', 'https://example.test/?token=abc', config), 'INVALID_TARGET');
  expectCode(() => validateTarget('url', 'not a url', config), 'INVALID_TARGET');

  assert.equal(validateTarget('image', 'ghcr.io/org/app:1.2.3@sha256:' + 'a'.repeat(64), config).targetKind, 'image');
  expectCode(() => validateTarget('image', 'docker.io/library/alpine:3.19', config), 'TARGET_NOT_ALLOWED');
  expectCode(() => validateTarget('image', 'ghcr.io/org/app; rm -rf /', config), 'INVALID_TARGET');
  expectCode(() => validateTarget('image', '-bad/image', config), 'INVALID_TARGET');
});

test('configuration loader requires secrets and validates bounds', () => {
  const cwd = makeTempDir();
  assert.throws(() => loadConfig({}, { cwd }), /API_AUTH_TOKEN/);
  assert.throws(() => loadConfig({ API_AUTH_TOKEN: ' '.repeat(32), DATABASE_URL: 'postgres://x' }, { cwd }), /API_AUTH_TOKEN/);
  assert.throws(
    () => loadConfig({ API_AUTH_TOKEN: 'a'.repeat(32) }, { cwd }),
    /DATABASE_URL/,
  );
  const config = loadConfig(
    {
      DATABASE_URL: 'postgresql://user:pass@localhost:5432/cdp',
      API_AUTH_TOKEN: 'a'.repeat(32),
      API_PORT: '9090',
      SCAN_ALLOWED_ROOTS: '/tmp/a,/tmp/b',
      SCAN_ALLOWED_HOSTS: 'Example.test,*.example.test',
      SCAN_ALLOWED_REGISTRIES: 'ghcr.io',
      WORKER_CONCURRENCY: '4',
      LOG_LEVEL: 'debug',
    },
    { cwd },
  );
  assert.equal(config.port, 9090);
  assert.deepEqual(config.allowedRoots, ['/tmp/a', '/tmp/b']);
  assert.deepEqual(config.allowedHosts, ['example.test', '*.example.test']);
  assert.deepEqual(config.allowedRegistries, ['ghcr.io']);
  assert.equal(config.workerConcurrency, 4);
  assert.equal(config.workerHeartbeatMs, 10000);
  assert.equal(config.staleJobMs, 300000);
  assert.equal(config.logLevel, 'debug');
  assert.throws(
    () =>
      loadConfig(
        {
          DATABASE_URL: 'postgres://x',
          API_AUTH_TOKEN: 'a'.repeat(32),
          WORKER_HEARTBEAT_MS: '10000',
          STALE_JOB_MS: '15000',
        },
        { cwd },
      ),
    /at least twice/,
  );
  assert.throws(
    () => loadConfig({ DATABASE_URL: 'postgres://x', API_AUTH_TOKEN: 'a'.repeat(32), API_PORT: '70000' }, { cwd }),
    /API_PORT/,
  );
  assert.throws(
    () => loadConfig({ DATABASE_URL: 'postgres://x', API_AUTH_TOKEN: 'a'.repeat(32), LOG_LEVEL: 'silly' }, { cwd }),
    /LOG_LEVEL/,
  );
  const noToken = loadConfig({ DATABASE_URL: 'postgres://x' }, { cwd, requireApiToken: false });
  assert.equal(noToken.apiToken, '');
  const toolsOnly = loadConfig({}, { cwd, requireApiToken: false, requireDatabase: false });
  assert.deepEqual(toolsOnly.allowedRoots, [cwd]);
  assert.equal(makeConfig(cwd).port, 0);
});
