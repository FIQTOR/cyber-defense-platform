import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AdapterRegistry, type ParseContext, type ToolAdapter, type ToolInvocation } from '../src/adapters/index.js';
import type { AppConfig } from '../src/core/config.js';
import { Logger } from '../src/core/logger.js';
import type { FindingDraft, Job, TargetKind, ToolMetadata } from '../src/core/types.js';
import { MemoryRepository } from '../src/persistence/memory.js';
import type { PlatformRepository } from '../src/persistence/repository.js';
import { buildRuntime, type PlatformRuntime } from '../src/runtime.js';

export const silentLogger = new Logger({ service: 'cdp-test' }, 'error', () => undefined);

export const FAKE_SCRIPT = `
const fs = require('node:fs');
const scenario = process.argv[1];
const marker = process.argv[2];
const report = process.argv[3];
if (scenario === 'hang') {
  process.on('SIGTERM', () => process.exit(143));
  setInterval(() => {}, 1000);
} else if (scenario === 'exit') {
  console.error('simulated failure password=supersecret');
  process.exit(3);
} else if (scenario === 'missing') {
  process.exit(0);
} else if (scenario === 'stdout') {
  process.stdout.write(JSON.stringify({ ok: true }) + '\\n');
} else if (scenario === 'stdout-huge') {
  const chunk = 'x'.repeat(65536);
  for (let i = 0; i < 64; i += 1) {
    process.stdout.write(chunk);
  }
} else if (scenario === 'flaky') {
  if (fs.existsSync(marker)) {
    fs.writeFileSync(report, JSON.stringify({ ok: true }));
  } else {
    fs.writeFileSync(marker, '1');
    process.exit(4);
  }
} else if (scenario === 'flaky-hang') {
  if (!fs.existsSync(marker)) {
    fs.writeFileSync(marker, '1');
    process.on('SIGTERM', () => process.exit(143));
    setInterval(() => {}, 1000);
  } else {
    fs.writeFileSync(report, JSON.stringify({ ok: true }));
  }
} else {
  fs.writeFileSync(report, JSON.stringify({ ok: true }));
}
`;

export function makeTempDir(prefix = 'cdp-test-'): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function makeConfig(tmpDir: string, overrides: Partial<AppConfig> = {}): AppConfig {
  return {
    databaseUrl: 'postgresql://unused:unused@127.0.0.1:1/unused',
    host: '127.0.0.1',
    port: 0,
    apiToken: 'test-token-that-is-at-least-24-characters',
    artifactDir: path.join(tmpDir, 'artifacts'),
    allowedRoots: [tmpDir],
    allowedHosts: ['example.test', '*.example.test'],
    allowedRegistries: [],
    profilesPath: path.join(tmpDir, 'profiles.json'),
    workerConcurrency: 2,
    pollMs: 50,
    schedulerPollMs: 50,
    workerHeartbeatMs: 10000,
    staleJobMs: 300000,
    retryBaseMs: 0,
    maxOutputBytes: 1024 * 1024,
    maxLogBytes: 32 * 1024,
    toolEnvAllowlist: ['PATH', 'HOME', 'TMPDIR', 'LANG'],
    logLevel: 'error',
    workerEnabled: true,
    schedulerEnabled: true,
    shutdownGraceMs: 100,
    ...overrides,
  };
}

export function makeJob(overrides: Partial<Job> = {}): Job {
  const now = new Date('2026-01-01T00:00:00.000Z').toISOString();
  return {
    id: '11111111-1111-4111-8111-111111111111',
    profileId: 'test-profile',
    tool: 'test-tool',
    target: '/tmp/target',
    targetKind: 'path',
    status: 'running',
    attempts: 1,
    maxRetries: 1,
    timeoutMs: 30000,
    scheduledAt: now,
    startedAt: now,
    finishedAt: null,
    cancelRequestedAt: null,
    errorCode: null,
    errorMessage: null,
    dedupeKey: 'dedupe',
    scopeKey: 'scope',
    options: {},
    autoResolve: false,
    resultSummary: null,
    source: 'cli',
    requestedBy: 'test',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

export function makeDraft(overrides: Partial<FindingDraft> = {}): FindingDraft {
  return {
    tool: 'fake',
    ruleId: 'fake-rule',
    title: 'Test finding',
    description: 'A synthetic finding used by tests.',
    cwe: ['CWE-89'],
    cve: [],
    asset: '/tmp/target',
    file: 'src/app.ts',
    line: 10,
    severity: 'high',
    confidence: 'high',
    evidence: { detail: 'safe evidence' },
    detectedAt: '2026-01-01T00:00:00.000Z',
    remediation: '',
    verificationStatus: 'unverified',
    references: ['https://example.test/advisory'],
    dedupeHint: 'event-1',
    ...overrides,
  };
}

export function makeFakeAdapter(
  provider: (context: ParseContext) => FindingDraft[],
): ToolAdapter {
  const metadata: ToolMetadata = {
    name: 'fake',
    displayName: 'Fake local adapter',
    license: 'test-only',
    repository: 'https://example.test/fake',
    binary: null,
    capabilities: ['sast'],
    targetKinds: ['path'],
    interfaceDescription: 'Local Node.js process used only in tests',
    retainsArtifact: false,
    limits: ['Test adapter. It never contacts a real scanner.'],
  };

  return {
    metadata,
    targetKinds: ['path'],
    buildInvocation(context): ToolInvocation {
      const scenario = String(context.options.scenario ?? 'success');
      const reportFile = path.join(context.workDir, 'fake-report.json');
      const marker =
        scenario === 'flaky' || scenario === 'flaky-hang'
          ? path.resolve(context.workDir, '..', '..', `flaky-${context.job.id}`)
          : context.target;
      const args = ['-e', FAKE_SCRIPT, scenario, marker, reportFile];
      if (scenario === 'stdout' || scenario === 'stdout-huge') {
        return {
          mode: 'process',
          command: process.execPath,
          args,
          output: 'stdout',
          acceptedExitCodes: [0],
        };
      }
      return {
        mode: 'process',
        command: process.execPath,
        args,
        output: 'file',
        reportFile,
        acceptedExitCodes: [0],
        ...(scenario === 'artifact'
          ? {
              artifact: {
                file: reportFile,
                name: 'fake-artifact.json',
                mediaType: 'application/json',
              },
            }
          : {}),
      };
    },
    parse(context: ParseContext): FindingDraft[] {
      const parsed = JSON.parse(context.rawOutput) as { ok?: boolean };
      if (parsed.ok !== true) {
        throw new Error('Fake report was not OK');
      }
      return provider(context);
    },
  };
}

export const DEFAULT_FAKE_PROFILES: Array<Record<string, unknown>> = [
  {
    id: 'fake',
    title: 'Fake success profile',
    tool: 'fake',
    targetKind: 'path',
    category: 'test',
    timeoutMs: 5000,
    maxRetries: 1,
    autoResolve: true,
    options: { scenario: 'success' },
  },
  {
    id: 'fake-flaky',
    title: 'Fake flaky profile',
    tool: 'fake',
    targetKind: 'path',
    category: 'test',
    timeoutMs: 5000,
    maxRetries: 1,
    autoResolve: false,
    options: { scenario: 'flaky' },
  },
  {
    id: 'fake-exit',
    title: 'Fake failing profile',
    tool: 'fake',
    targetKind: 'path',
    category: 'test',
    timeoutMs: 5000,
    maxRetries: 0,
    autoResolve: false,
    options: { scenario: 'exit' },
  },
  {
    id: 'fake-hang',
    title: 'Fake timeout profile',
    tool: 'fake',
    targetKind: 'path',
    category: 'test',
    timeoutMs: 1000,
    maxRetries: 0,
    autoResolve: false,
    options: { scenario: 'hang' },
  },
  {
    id: 'fake-cancel',
    title: 'Fake cancellation profile',
    tool: 'fake',
    targetKind: 'path',
    category: 'test',
    timeoutMs: 10000,
    maxRetries: 0,
    autoResolve: false,
    options: { scenario: 'hang' },
  },
  {
    id: 'fake-shutdown',
    title: 'Fake shutdown profile',
    tool: 'fake',
    targetKind: 'path',
    category: 'test',
    timeoutMs: 10000,
    maxRetries: 1,
    autoResolve: false,
    options: { scenario: 'flaky-hang' },
  },
  {
    id: 'fake-artifact',
    title: 'Fake artifact profile',
    tool: 'fake',
    targetKind: 'path',
    category: 'test',
    timeoutMs: 5000,
    maxRetries: 0,
    autoResolve: false,
    options: { scenario: 'artifact' },
  },
  {
    id: 'fake-missing',
    title: 'Fake missing report profile',
    tool: 'fake',
    targetKind: 'path',
    category: 'test',
    timeoutMs: 5000,
    maxRetries: 0,
    autoResolve: false,
    options: { scenario: 'missing' },
  },
];

export interface TestHarness {
  tmpDir: string;
  config: AppConfig;
  repository: PlatformRepository;
  runtime: PlatformRuntime;
  target: string;
  setProvider(provider: (context: ParseContext) => FindingDraft[]): void;
  close(): Promise<void>;
}

export interface HarnessOptions {
  repository?: PlatformRepository;
  buildApi?: boolean;
  profiles?: Array<Record<string, unknown>>;
  provider?: (context: ParseContext) => FindingDraft[];
  configOverrides?: Partial<AppConfig>;
}

export function createHarness(options: HarnessOptions = {}): TestHarness {
  const tmpDir = makeTempDir();
  const workspace = path.join(tmpDir, 'workspace');
  fs.mkdirSync(workspace, { recursive: true });
  const target = path.join(workspace, 'project');
  fs.mkdirSync(target, { recursive: true });
  fs.writeFileSync(path.join(target, 'app.ts'), 'export const value = 1;\n');

  const config = makeConfig(tmpDir, { profilesPath: path.join(tmpDir, 'profiles.json'), ...options.configOverrides });
  fs.writeFileSync(
    config.profilesPath,
    JSON.stringify({ profiles: options.profiles ?? DEFAULT_FAKE_PROFILES }, null, 2),
  );

  let provider = options.provider ?? (() => []);
  const adapter = makeFakeAdapter((context) => provider(context));
  const repository = options.repository ?? new MemoryRepository();
  const runtime = buildRuntime(config, {
    repository,
    logger: silentLogger,
    adapters: new AdapterRegistry([adapter]),
    baseEnv: process.env,
    buildApi: options.buildApi ?? false,
  });

  return {
    tmpDir,
    config,
    repository,
    runtime,
    target,
    setProvider(next) {
      provider = next;
    },
    async close() {
      await runtime.worker.stop(0).catch(() => undefined);
      await runtime.scheduler.stop().catch(() => undefined);
      if (runtime.app) {
        await runtime.app.close().catch(() => undefined);
      }
      await repository.close().catch(() => undefined);
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

export async function waitFor(
  predicate: () => Promise<boolean> | boolean,
  timeoutMs = 4000,
  intervalMs = 25,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw new Error('Timed out waiting for condition');
}

export function isUnknownTargetKind(kind: string): kind is TargetKind {
  return ['path', 'git', 'file', 'image', 'url', 'none'].includes(kind);
}
