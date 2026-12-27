import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';
import type { AppConfig } from '../core/config.js';
import { buildFinding } from '../core/findings.js';
import type { Logger } from '../core/logger.js';
import { sanitizeText } from '../core/redaction.js';
import type {
  FindingDraft,
  Job,
  JobLogEntry,
  JobResultSummary,
} from '../core/types.js';
import type { PlatformRepository } from '../persistence/repository.js';
import type { AdapterRegistry, ToolAdapter, ToolInvocation } from '../adapters/index.js';
import type { KnowledgeBase } from '../knowledge/knowledge-base.js';
import { validateTarget } from './targets.js';

export type AttemptResult =
  | { kind: 'success'; summary: JobResultSummary }
  | { kind: 'failure'; code: string; message: string; retryable: boolean }
  | { kind: 'timeout'; message: string }
  | { kind: 'cancelled' }
  | { kind: 'shutdown' };

export interface RunnerDependencies {
  config: AppConfig;
  repository: PlatformRepository;
  adapters: AdapterRegistry;
  knowledge: KnowledgeBase;
  logger: Logger;
  baseEnv?: NodeJS.ProcessEnv;
  now?: () => Date;
}

interface SpawnCapture {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: Buffer;
  stderr: string;
  stdoutTruncated: boolean;
  timedOut: boolean;
  abortReason: string | null;
  spawnError: NodeJS.ErrnoException | null;
}

const KILL_GRACE_MS = 3000;

export class JobRunner {
  private readonly now: () => Date;

  constructor(private readonly deps: RunnerDependencies) {
    this.now = deps.now ?? (() => new Date());
  }

  async execute(job: Job, signal: AbortSignal): Promise<AttemptResult> {
    const adapter = this.deps.adapters.get(job.tool);
    if (!adapter) {
      await this.log(job, 'error', `No adapter is registered for tool "${job.tool}"`);
      return {
        kind: 'failure',
        code: 'UNKNOWN_TOOL',
        message: `No adapter is registered for tool "${job.tool}"`,
        retryable: false,
      };
    }

    if (signal.aborted) {
      return this.abortResult(signal.reason);
    }

    // Re-check the target just before execution. A symlink or file may have
    // changed after the job was queued.
    try {
      const validated = validateTarget(job.targetKind, job.target, this.deps.config);
      if (validated.target !== job.target) {
        throw new Error('Target resolved to a different value than requested');
      }
    } catch (error) {
      const message = `Target is no longer valid: ${this.errorText(error)}`;
      await this.log(job, 'error', message);
      return { kind: 'failure', code: 'TARGET_INVALID', message, retryable: false };
    }

    const workDir = path.join(this.deps.config.artifactDir, 'work', job.id, `attempt-${job.attempts}`);
    try {
      await fsp.rm(workDir, { recursive: true, force: true });
      await fsp.mkdir(workDir, { recursive: true, mode: 0o700 });
    } catch (error) {
      return {
        kind: 'failure',
        code: 'FILESYSTEM_ERROR',
        message: `Cannot prepare work directory: ${this.errorText(error)}`,
        retryable: true,
      };
    }

    try {
      let invocation: ToolInvocation;
      const toolEnv = this.buildToolEnv(job.tool);
      try {
        invocation = adapter.buildInvocation({
          job,
          target: job.target,
          options: job.options,
          workDir,
          env: toolEnv,
        });
      } catch (error) {
        const message = `Invalid adapter configuration: ${this.errorText(error)}`;
        await this.log(job, 'error', message);
        return { kind: 'failure', code: 'INVALID_INVOCATION', message, retryable: false };
      }

      await this.log(job, 'info', `Starting attempt ${job.attempts} for ${adapter.metadata.displayName}`);

      let rawOutput: string;
      if (invocation.mode === 'read-file') {
        if (signal.aborted) {
          return this.abortResult(signal.reason);
        }
        const read = await this.readBoundedFile(invocation.file, this.deps.config.maxOutputBytes);
        if (!read.ok) {
          return read.failure;
        }
        rawOutput = read.content.toString('utf8');
        await this.log(job, 'info', `Read alert file (${Buffer.byteLength(rawOutput, 'utf8')} bytes)`);
      } else {
        const captured = await this.runProcess(job, invocation, signal, workDir, toolEnv);
        if (captured.kind !== 'captured') {
          return captured.result;
        }
        const capture = captured.capture;
        if (capture.stderr.trim().length > 0) {
          await this.log(job, 'warn', `tool stderr: ${sanitizeText(capture.stderr, 800)}`);
        }

        if (invocation.output === 'stdout') {
          rawOutput = capture.stdout.toString('utf8');
        } else {
          const reportFile = invocation.reportFile;
          if (!reportFile) {
            return {
              kind: 'failure',
              code: 'INVALID_INVOCATION',
              message: 'Adapter did not declare a report file',
              retryable: false,
            };
          }
          const read = await this.readBoundedFile(reportFile, this.deps.config.maxOutputBytes, workDir);
          if (!read.ok) {
            return read.failure;
          }
          rawOutput = read.content.toString('utf8');
        }
      }

      if (signal.aborted) {
        return this.abortResult(signal.reason);
      }

      let drafts: FindingDraft[];
      try {
        drafts = adapter.parse({
          job,
          target: job.target,
          options: job.options,
          rawOutput,
          now: this.now(),
          knowledge: this.deps.knowledge,
        });
      } catch (error) {
        const message = `Could not parse ${adapter.metadata.displayName} output: ${this.errorText(error)}`;
        await this.log(job, 'error', message);
        return { kind: 'failure', code: 'PARSE_ERROR', message, retryable: false };
      }

      const artifact =
        invocation.mode === 'process' && invocation.artifact ? invocation.artifact : undefined;
      const artifacts: JobResultSummary['artifacts'] = [];
      if (artifact) {
        try {
          const copied = await this.copyArtifact(job, artifact, workDir);
          artifacts.push(copied);
        } catch (error) {
          const message = `Could not store artifact: ${this.errorText(error)}`;
          await this.log(job, 'error', message);
          return { kind: 'failure', code: 'ARTIFACT_ERROR', message, retryable: true };
        }
      }

      let newFindings = 0;
      let reopenedFindings = 0;
      const touchedFingerprints = new Set<string>();

      for (const draft of drafts) {
        if (draft.tool !== adapter.metadata.name) {
          const message = `Adapter returned a draft for tool "${draft.tool}" instead of "${adapter.metadata.name}"`;
          await this.log(job, 'error', message);
          return { kind: 'failure', code: 'ADAPTER_ERROR', message, retryable: false };
        }
        try {
          const now = this.now();
          const enriched = this.deps.knowledge.enrich(draft);
          const finding = buildFinding(enriched.draft, enriched.asvs, {
            jobId: job.id,
            profileId: job.profileId,
            scopeKey: job.scopeKey,
            now,
          });
          if (touchedFingerprints.has(finding.fingerprint)) {
            // One tool run can mention the same rule twice (for example grouped
            // ZAP instances). Keep the first normalized observation for this run.
            continue;
          }
          touchedFingerprints.add(finding.fingerprint);
          const saved = await this.deps.repository.saveFinding({ finding, now });
          if (saved.created) {
            newFindings += 1;
          }
          if (saved.reopened) {
            reopenedFindings += 1;
          }
        } catch (error) {
          const message = `Could not normalize a finding: ${this.errorText(error)}`;
          await this.log(job, 'error', message);
          return { kind: 'failure', code: 'FINDING_ERROR', message, retryable: false };
        }
      }

      let resolvedFindings = 0;
      if (job.autoResolve) {
        const resolved = await this.deps.repository.resolveMissingFindings(
          job.scopeKey,
          job.id,
          this.now(),
        );
        resolvedFindings = resolved.length;
      }

      const summary: JobResultSummary = {
        findingCount: touchedFingerprints.size,
        newFindings,
        reopenedFindings,
        resolvedFindings,
        artifacts,
      };
      await this.log(
        job,
        'info',
        `Scan finished: ${summary.findingCount} findings (${newFindings} new, ${reopenedFindings} reopened, ${resolvedFindings} resolved)`,
      );
      return { kind: 'success', summary };
    } catch (error) {
      const message = `Unexpected runner error: ${this.errorText(error)}`;
      await this.log(job, 'error', message);
      return { kind: 'failure', code: 'RUNNER_ERROR', message, retryable: true };
    } finally {
      await fsp.rm(workDir, { recursive: true, force: true }).catch(() => undefined);
      // Remove the job directory if it became empty. Artifacts live separately.
      await fsp
        .rmdir(path.join(this.deps.config.artifactDir, 'work', job.id))
        .catch(() => undefined);
    }
  }

  private async runProcess(
    job: Job,
    invocation: Extract<ToolInvocation, { mode: 'process' }>,
    signal: AbortSignal,
    workDir: string,
    env: NodeJS.ProcessEnv,
  ): Promise<{ kind: 'captured'; capture: SpawnCapture } | { kind: 'result'; result: AttemptResult }> {
    const captureStdout = invocation.output === 'stdout';
    const capture = await new Promise<SpawnCapture>((resolve) => {
      const stdoutChunks: Buffer[] = [];
      let stdoutBytes = 0;
      let stdoutTruncated = false;
      const stderrChunks: Buffer[] = [];
      let stderrBytes = 0;
      let settled = false;
      let timedOut = false;
      let abortReason: string | null = null;
      let spawnError: NodeJS.ErrnoException | null = null;

      const useProcessGroup = process.platform !== 'win32';
      const child = spawn(invocation.command, invocation.args, {
        cwd: workDir,
        env,
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        detached: useProcessGroup,
      });

      const signalChild = (sig: NodeJS.Signals): void => {
        if (useProcessGroup && child.pid) {
          try {
            process.kill(-child.pid, sig);
            return;
          } catch {
            // Process group may already have exited; fall back to direct child.
          }
        }
        try {
          child.kill(sig);
        } catch {
          // The process may already have exited.
        }
      };

      let killTimer: NodeJS.Timeout | undefined;
      const terminate = (): void => {
        if (settled) {
          return;
        }
        signalChild('SIGTERM');
        killTimer = setTimeout(() => {
          if (!settled) {
            signalChild('SIGKILL');
          }
        }, KILL_GRACE_MS);
        killTimer.unref?.();
      };

      const onAbort = (): void => {
        abortReason = String(signal.reason ?? 'cancelled');
        terminate();
      };
      signal.addEventListener('abort', onAbort, { once: true });

      const timeout = setTimeout(() => {
        timedOut = true;
        terminate();
      }, job.timeoutMs);
      timeout.unref?.();

      // The signal may already be aborted before this listener was attached.
      if (signal.aborted) {
        abortReason = String(signal.reason ?? 'cancelled');
        terminate();
      }

      child.stdout?.on('data', (chunk: Buffer) => {
        if (!captureStdout || stdoutTruncated) {
          return;
        }
        const remaining = this.deps.config.maxOutputBytes - stdoutBytes;
        if (chunk.length > remaining) {
          stdoutTruncated = true;
          terminate();
          return;
        }
        stdoutChunks.push(chunk);
        stdoutBytes += chunk.length;
      });

      child.stderr?.on('data', (chunk: Buffer) => {
        const remaining = this.deps.config.maxLogBytes - stderrBytes;
        if (remaining <= 0) {
          return;
        }
        const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
        stderrChunks.push(slice);
        stderrBytes += slice.length;
      });

      child.on('error', (error: NodeJS.ErrnoException) => {
        spawnError = error;
        if (!settled) {
          settled = true;
          clearTimeout(timeout);
          if (killTimer) {
            clearTimeout(killTimer);
          }
          signal.removeEventListener('abort', onAbort);
          resolve({
            exitCode: null,
            signal: null,
            stdout: Buffer.concat(stdoutChunks),
            stderr: Buffer.concat(stderrChunks).toString('utf8'),
            stdoutTruncated,
            timedOut,
            abortReason,
            spawnError,
          });
        }
      });

      child.on('close', (code, closeSignal) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timeout);
        if (killTimer) {
          clearTimeout(killTimer);
        }
        signal.removeEventListener('abort', onAbort);
        resolve({
          exitCode: code,
          signal: closeSignal,
          stdout: Buffer.concat(stdoutChunks),
          stderr: Buffer.concat(stderrChunks).toString('utf8'),
          stdoutTruncated,
          timedOut,
          abortReason,
          spawnError,
        });
      });
    });

    if (capture.timedOut) {
      const message = `Tool timed out after ${job.timeoutMs} ms`;
      await this.log(job, 'warn', message);
      return { kind: 'result', result: { kind: 'timeout', message } };
    }
    if (capture.abortReason !== null) {
      return { kind: 'result', result: this.abortResult(capture.abortReason) };
    }
    if (capture.stdoutTruncated) {
      const message = `Tool output exceeded ${this.deps.config.maxOutputBytes} bytes`;
      await this.log(job, 'error', message);
      return {
        kind: 'result',
        result: { kind: 'failure', code: 'OUTPUT_TOO_LARGE', message, retryable: false },
      };
    }
    if (capture.spawnError) {
      const code = capture.spawnError.code === 'ENOENT' ? 'TOOL_NOT_FOUND' : 'TOOL_SPAWN_FAILED';
      const message =
        code === 'TOOL_NOT_FOUND'
          ? `Tool binary not found: ${invocation.command}`
          : `Could not start ${invocation.command}: ${capture.spawnError.code ?? 'spawn error'}`;
      await this.log(job, 'error', message);
      return {
        kind: 'result',
        result: { kind: 'failure', code, message, retryable: false },
      };
    }
    if (capture.exitCode === null || !invocation.acceptedExitCodes.includes(capture.exitCode)) {
      const stderrSummary = sanitizeText(capture.stderr, 500);
      const exit = capture.exitCode === null ? `signal ${capture.signal ?? 'unknown'}` : `code ${capture.exitCode}`;
      const message = `Tool exited with ${exit}${stderrSummary ? `: ${stderrSummary}` : ''}`;
      await this.log(job, 'error', message);
      return {
        kind: 'result',
        result: { kind: 'failure', code: 'TOOL_EXIT_ERROR', message, retryable: true },
      };
    }
    return { kind: 'captured', capture };
  }

  private async readBoundedFile(
    filePath: string,
    maxBytes: number,
    withinDir?: string,
  ): Promise<{ ok: true; content: Buffer } | { ok: false; failure: AttemptResult }> {
    try {
      const stats = withinDir ? await fsp.lstat(filePath) : await fsp.stat(filePath);
      if (!stats.isFile()) {
        return {
          ok: false,
          failure: {
            kind: 'failure',
            code: 'REPORT_MISSING',
            message: 'Tool did not create a regular report file',
            retryable: false,
          },
        };
      }
      if (withinDir) {
        const realDir = await fsp.realpath(withinDir);
        const realFile = await fsp.realpath(filePath);
        if (realFile !== realDir && !realFile.startsWith(`${realDir}${path.sep}`)) {
          return {
            ok: false,
            failure: {
              kind: 'failure',
              code: 'REPORT_READ_ERROR',
              message: 'Tool report resolved outside the job work directory',
              retryable: false,
            },
          };
        }
      }
      if (stats.size > maxBytes) {
        return {
          ok: false,
          failure: {
            kind: 'failure',
            code: 'OUTPUT_TOO_LARGE',
            message: `Report exceeded ${maxBytes} bytes`,
            retryable: false,
          },
        };
      }
      return { ok: true, content: await fsp.readFile(filePath) };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      return {
        ok: false,
        failure: {
          kind: 'failure',
          code: code === 'ENOENT' ? 'REPORT_MISSING' : 'REPORT_READ_ERROR',
          message:
            code === 'ENOENT'
              ? 'Tool did not create the expected report file'
              : `Could not read tool report: ${this.errorText(error)}`,
          retryable: code !== 'ENOENT',
        },
      };
    }
  }

  private async copyArtifact(
    job: Job,
    artifact: { file: string; name: string; mediaType: string },
    workDir: string,
  ): Promise<JobResultSummary['artifacts'][number]> {
    const stats = await fsp.lstat(artifact.file);
    if (!stats.isFile()) {
      throw new Error('Artifact source is not a regular file');
    }
    const realWorkDir = await fsp.realpath(workDir);
    const realSource = await fsp.realpath(artifact.file);
    if (realSource !== realWorkDir && !realSource.startsWith(`${realWorkDir}${path.sep}`)) {
      throw new Error('Artifact source resolved outside the job work directory');
    }
    if (stats.size > this.deps.config.maxOutputBytes) {
      throw new Error(`Artifact exceeded ${this.deps.config.maxOutputBytes} bytes`);
    }
    const safeName = path.basename(artifact.name);
    const destinationDir = path.join(this.deps.config.artifactDir, 'artifacts', job.id);
    await fsp.mkdir(destinationDir, { recursive: true, mode: 0o700 });
    const destination = path.join(destinationDir, safeName);
    await fsp.copyFile(realSource, destination);
    await fsp.chmod(destination, 0o600);
    const content = await fsp.readFile(destination);
    return {
      name: safeName,
      mediaType: artifact.mediaType,
      bytes: content.byteLength,
      sha256: crypto.createHash('sha256').update(content).digest('hex'),
    };
  }

  private buildToolEnv(toolName?: string): NodeJS.ProcessEnv {
    const source = this.deps.baseEnv ?? process.env;
    const env: NodeJS.ProcessEnv = {};
    const toolScopedPrefixes: Record<string, string> = {
      TRIVY_: 'trivy',
      SEMGREP_: 'semgrep',
      GITLEAKS_: 'gitleaks',
      TRUFFLEHOG_: 'trufflehog',
    };
    for (const name of this.deps.config.toolEnvAllowlist) {
      const value = source[name];
      if (value === undefined) {
        continue;
      }
      const matchedPrefix = Object.keys(toolScopedPrefixes).find((prefix) => name.startsWith(prefix));
      if (matchedPrefix && toolName && toolScopedPrefixes[matchedPrefix] !== toolName) {
        continue;
      }
      env[name] = value;
    }
    // Never pass platform secrets to a scanner process, even if a broad
    // environment allowlist is configured.
    delete env.API_AUTH_TOKEN;
    delete env.DATABASE_URL;
    return env;
  }

  private abortResult(reason: string): AttemptResult {
    if (reason === 'shutdown') {
      return { kind: 'shutdown' };
    }
    return { kind: 'cancelled' };
  }

  private errorText(error: unknown): string {
    return sanitizeText(error instanceof Error ? error.message : String(error), 500);
  }

  async log(job: Job, level: JobLogEntry['level'], message: string): Promise<void> {
    const text = sanitizeText(message, 1000);
    try {
      await this.deps.repository.appendJobLog(job.id, level, text, this.now());
    } catch (error) {
      this.deps.logger.error('Failed to store job log', {
        jobId: job.id,
        error: this.errorText(error),
      });
    }
    const log = this.deps.logger.child({ jobId: job.id, tool: job.tool });
    if (level === 'error') {
      log.error(text);
    } else if (level === 'warn') {
      log.warn(text);
    } else {
      log.debug(text);
    }
  }
}
