#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { loadConfig } from '../core/config.js';
import { AppError } from '../core/errors.js';
import { createLogger } from '../core/logger.js';
import { isTerminalJobStatus, type Finding, type Job, type JobSource } from '../core/types.js';
import { createDefaultRegistry } from '../adapters/index.js';
import { KnowledgeBase } from '../knowledge/knowledge-base.js';
import { checkBinary } from '../engine/tool-status.js';
import { failingFindings, isSeverity, listAllJobFindings, waitDeadlineMs } from '../engine/gate.js';
import { createPostgresRepository, runMigrations } from '../persistence/index.js';
import { buildRuntime } from '../runtime.js';

const HELP = `Cyber Defense Platform CLI

Usage:
  cdp migrate
  cdp tools
  cdp scan --profile <id> [--target <path|url|image>] [--wait] [--fail-on <severity> (requires --wait)] [--source cli|precommit]
  cdp job <job-id>

Commands:
  migrate   Apply pending SQL migrations to DATABASE_URL
  tools     List registered adapters and whether their binary is on PATH
  scan      Queue a scan. With --wait, process it in this process and wait.
  job       Show a job and its logs

Environment:
  DATABASE_URL, SCAN_ALLOWED_ROOTS, SCAN_ALLOWED_HOSTS, SCAN_ALLOWED_REGISTRIES,
  CDP_PROFILES_PATH, ARTIFACT_DIR, RETRY_BASE_MS, WORKER_POLL_MS, LOG_LEVEL
`;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function commandTools(): Promise<void> {
  const config = loadConfig(process.env, { requireApiToken: false, requireDatabase: false });
  const adapters = createDefaultRegistry();
  const knowledge = KnowledgeBase.loadDefault();
  process.stdout.write(`ASVS requirements loaded: ${knowledge.asvs.size()}\n\n`);
  const rows = adapters.list().map((adapter) => {
    const status = checkBinary(adapter.metadata.binary);
    return {
      name: adapter.metadata.name,
      available: adapter.metadata.binary === null ? 'file-ingest' : status.available ? `yes (${status.resolvedPath})` : 'no',
      license: adapter.metadata.license,
      interface: adapter.metadata.interfaceDescription,
    };
  });
  const width = Math.max(...rows.map((row) => row.name.length), 4);
  for (const row of rows) {
    process.stdout.write(`${row.name.padEnd(width)}  ${row.available}\n`);
    process.stdout.write(`${' '.repeat(width)}  ${row.license} | ${row.interface}\n`);
  }
  void config;
}

async function commandMigrate(): Promise<void> {
  const config = loadConfig(process.env, { requireApiToken: false });
  const { repository, pool } = await createPostgresRepository(config.databaseUrl);
  try {
    const applied = await runMigrations(pool);
    if (applied.length === 0) {
      process.stdout.write('Database is up to date.\n');
    } else {
      process.stdout.write(`Applied migrations: ${applied.join(', ')}\n`);
    }
  } finally {
    await repository.close();
  }
}

async function commandJob(id: string): Promise<void> {
  const config = loadConfig(process.env, { requireApiToken: false });
  const { repository } = await createPostgresRepository(config.databaseUrl);
  try {
    const job = await repository.getJob(id);
    if (!job) {
      process.stderr.write(`Job not found: ${id}\n`);
      process.exitCode = 1;
      return;
    }
    process.stdout.write(`${JSON.stringify(job, null, 2)}\n`);
    const logs = await repository.listJobLogs(id);
    if (logs.length > 0) {
      process.stdout.write('\nLogs:\n');
      for (const entry of logs) {
        process.stdout.write(`${entry.ts} ${entry.level.toUpperCase()} ${entry.message}\n`);
      }
    }
  } finally {
    await repository.close();
  }
}

async function runScan(options: {
  profile?: string;
  target?: string;
  wait: boolean;
  failOn?: string;
  source: JobSource;
}): Promise<void> {
  if (!options.profile) {
    throw new Error('--profile is required');
  }
  const failOn = options.failOn?.toLowerCase();
  if (failOn !== undefined && !isSeverity(failOn)) {
    throw new Error('--fail-on must be one of: critical, high, medium, low, info, unknown');
  }
  if (failOn !== undefined && !options.wait) {
    throw new Error('--fail-on requires --wait');
  }

  const config = loadConfig(process.env, { requireApiToken: false });
  const logger = createLogger(config.logLevel);
  const { repository } = await createPostgresRepository(config.databaseUrl);
  let runtime: ReturnType<typeof buildRuntime> | null = null;
  let interrupted = false;
  const onSignal = (): void => {
    interrupted = true;
    if (runtime) {
      void runtime.worker.stop(0);
    }
  };

  try {
    runtime = buildRuntime(config, { repository, logger, buildApi: false });
    const queued = await runtime.scanService.enqueue({
      profileId: options.profile,
      target: options.target,
      source: options.source,
      requestedBy: options.source === 'precommit' ? 'pre-commit' : 'cli',
      now: new Date(),
    });
    let job: Job = queued.job;
    process.stdout.write(`Job ${job.id}: ${job.status} (${job.tool}, profile ${job.profileId})\n`);
    if (!queued.created) {
      process.stdout.write('An active job for this profile and target already exists. Using it.\n');
    }

    if (options.wait) {
      process.on('SIGINT', onSignal);
      process.on('SIGTERM', onSignal);
      // An existing running job may belong to a worker that crashed. Allow its
      // lease to expire so runOnce can recover it before giving up.
      const staleLeaseAllowance =
        !queued.created && job.status === 'running' ? config.staleJobMs : 0;
      const deadline = Date.now() + waitDeadlineMs(job, config.retryBaseMs) + staleLeaseAllowance;
      while (!interrupted && !isTerminalJobStatus(job.status)) {
        await runtime.worker.runOnce(new Date());
        if (interrupted) {
          break;
        }
        const latest = await repository.getJob(job.id);
        if (!latest) {
          throw new Error('Job disappeared while waiting');
        }
        job = latest;
        if (isTerminalJobStatus(job.status)) {
          break;
        }
        if (Date.now() > deadline) {
          throw new Error(`Timed out while waiting for job ${job.id}`);
        }
        await sleep(Math.min(500, Math.max(config.pollMs, 50)));
      }
      if (interrupted) {
        await runtime.worker.stop(0);
        process.stderr.write(`Interrupted while waiting for job ${job.id}.\n`);
        process.exitCode = 130;
        return;
      }
    }

    const summary = job.resultSummary;
    process.stdout.write(
      `Job ${job.id} finished with status ${job.status}` +
        `${job.errorCode ? ` (${job.errorCode}: ${job.errorMessage ?? ''})` : ''}\n`,
    );
    if (summary) {
      process.stdout.write(
        `Findings: ${summary.findingCount} total, ${summary.newFindings} new, ` +
          `${summary.reopenedFindings} reopened, ${summary.resolvedFindings} resolved\n`,
      );
      for (const artifact of summary.artifacts) {
        process.stdout.write(`Artifact: ${artifact.name} (${artifact.bytes} bytes, sha256 ${artifact.sha256})\n`);
      }
    }

    if (!isTerminalJobStatus(job.status)) {
      process.exitCode = 0;
      return;
    }

    if (job.status !== 'succeeded') {
      const logs = await repository.listJobLogs(job.id);
      for (const entry of logs.slice(-5)) {
        process.stderr.write(`${entry.level.toUpperCase()} ${entry.message}\n`);
      }
      process.exitCode = 1;
      return;
    }

    if (options.wait && failOn !== undefined) {
      const findings = await listAllJobFindings(repository, job.id);
      const failed = failingFindings(findings, failOn);
      if (failed.length > 0) {
        process.stderr.write(
          `${failed.length} finding(s) at or above ${failOn}:\n`,
        );
        for (const finding of failed) {
          printFinding(finding);
        }
        process.exitCode = 1;
      }
    }
  } finally {
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
    if (runtime) {
      await runtime.repository.close().catch(() => undefined);
    } else {
      await repository.close().catch(() => undefined);
    }
  }
}

function printFinding(finding: Finding): void {
  const location = [finding.file, finding.line].filter((part) => part !== null && part !== undefined).join(':');
  process.stderr.write(
    `  ${finding.severity.toUpperCase()} ${finding.id} [${finding.tool}] ${finding.title}` +
      `${location ? ` (${location})` : ''} asset=${finding.asset}\n`,
  );
}

async function main(): Promise<void> {
  const parsed = parseArgs({
    args: process.argv.slice(2),
    allowPositionals: true,
    options: {
      profile: { type: 'string' },
      target: { type: 'string' },
      wait: { type: 'boolean', default: false },
      'fail-on': { type: 'string' },
      source: { type: 'string', default: 'cli' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  const [command, argument] = parsed.positionals;
  const values = parsed.values;

  if (values.help || !command || command === 'help') {
    process.stdout.write(HELP);
    return;
  }

  switch (command) {
    case 'tools':
      await commandTools();
      break;
    case 'migrate':
      await commandMigrate();
      break;
    case 'job':
      if (!argument) {
        throw new Error('Usage: cdp job <job-id>');
      }
      await commandJob(argument);
      break;
    case 'scan': {
      const source = String(values.source ?? 'cli');
      if (source !== 'cli' && source !== 'precommit') {
        throw new Error('--source must be cli or precommit');
      }
      await runScan({
        profile: values.profile as string | undefined,
        target: values.target as string | undefined,
        wait: values.wait === true,
        failOn: values['fail-on'] as string | undefined,
        source,
      });
      break;
    }
    default:
      process.stderr.write(`Unknown command: ${command}\n\n${HELP}`);
      process.exitCode = 1;
  }
}

main().catch((error: unknown) => {
  if (error instanceof AppError) {
    process.stderr.write(`Error [${error.code}]: ${error.message}\n`);
  } else {
    process.stderr.write(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
  }
  process.exitCode = 1;
});
