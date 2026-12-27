import type { Logger } from '../core/logger.js';
import { sanitizeText } from '../core/redaction.js';
import type { Job } from '../core/types.js';
import type { JobAttemptOutcome, PlatformRepository } from '../persistence/repository.js';
import type { AttemptResult, JobRunner } from './runner.js';

export interface WorkerDependencies {
  repository: PlatformRepository;
  runner: JobRunner;
  logger: Logger;
  concurrency: number;
  pollMs: number;
  heartbeatMs: number;
  staleJobMs: number;
  retryBaseMs: number;
  cancelPollMs?: number;
  now?: () => Date;
}

export class Worker {
  private readonly now: () => Date;
  private readonly activeTasks = new Set<Promise<unknown>>();
  private readonly controllers = new Map<string, AbortController>();
  private pollTimer: NodeJS.Timeout | null = null;
  private tickPromise: Promise<number> | null = null;
  private stopping = false;

  constructor(private readonly deps: WorkerDependencies) {
    this.now = deps.now ?? (() => new Date());
  }

  get activeCount(): number {
    return this.activeTasks.size;
  }

  start(): void {
    if (this.pollTimer) {
      return;
    }
    this.stopping = false;
    this.pollTimer = setInterval(() => {
      void this.tick().catch((error: unknown) => {
        this.deps.logger.error('Worker tick failed', { error: this.errorText(error) });
      });
    }, this.deps.pollMs);
    this.pollTimer.unref?.();
    void this.tick().catch((error: unknown) => {
      this.deps.logger.error('Worker tick failed', { error: this.errorText(error) });
    });
  }

  async stop(drainMs = 0): Promise<void> {
    this.stopping = true;
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.tickPromise) {
      await this.tickPromise.catch(() => undefined);
    }
    const tasks = [...this.activeTasks];
    if (tasks.length > 0 && drainMs > 0) {
      await Promise.race([
        Promise.allSettled(tasks),
        new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, drainMs);
          timer.unref?.();
        }),
      ]);
    }
    for (const controller of this.controllers.values()) {
      if (!controller.signal.aborted) {
        controller.abort('shutdown');
      }
    }
    await Promise.allSettled([...this.activeTasks]);
  }

  /**
   * Claim up to the concurrency limit and start jobs in the background.
   * Returns the number of jobs claimed.
   */
  async tick(now: Date = this.now()): Promise<number> {
    if (this.stopping || this.tickPromise) {
      // Never run two claim passes at once. Overlapping passes can each see a
      // free slot and claim more jobs than the configured concurrency.
      return 0;
    }
    const promise = this.tickInternal(now);
    this.tickPromise = promise;
    try {
      return await promise;
    } finally {
      if (this.tickPromise === promise) {
        this.tickPromise = null;
      }
    }
  }

  private async tickInternal(now: Date): Promise<number> {
    await this.recoverStale(now);
    let claimed = 0;
    while (!this.stopping && this.activeTasks.size < this.deps.concurrency) {
      const job = await this.deps.repository.claimNextJob(now);
      if (!job) {
        break;
      }
      claimed += 1;
      const task = this.runClaimed(job)
        .catch((error: unknown) => {
          this.deps.logger.error('Claimed job failed unexpectedly', {
            jobId: job.id,
            error: this.errorText(error),
          });
        })
        .finally(() => {
          this.activeTasks.delete(task);
        });
      this.activeTasks.add(task);
    }
    return claimed;
  }

  /** Claim and fully process one job. Intended for CLI use and deterministic tests. */
  async runOnce(now: Date = this.now()): Promise<Job | null> {
    // CLI-only users have no background worker. Recover expired leases here too
    // so one crashed CLI run cannot block the same scan forever.
    await this.recoverStale(now);
    const job = await this.deps.repository.claimNextJob(now);
    if (!job) {
      return null;
    }
    const task = this.runClaimed(job);
    this.activeTasks.add(task);
    try {
      return await task;
    } finally {
      this.activeTasks.delete(task);
    }
  }

  private async recoverStale(now: Date): Promise<void> {
    const recovered = await this.deps.repository.recoverStaleJobs(now, this.deps.staleJobMs);
    if (recovered > 0) {
      this.deps.logger.warn('Recovered stale running jobs', { count: recovered });
    }
  }

  private async runClaimed(job: Job): Promise<Job> {
    const controller = new AbortController();
    this.controllers.set(job.id, controller);
    const monitorMs = this.deps.cancelPollMs ?? 250;
    const monitor = setInterval(() => {
      if (controller.signal.aborted) {
        return;
      }
      void this.deps.repository
        .getJob(job.id)
        .then((latest) => {
          if (latest?.cancelRequestedAt && !controller.signal.aborted) {
            controller.abort('cancelled');
          }
        })
        .catch(() => undefined);
    }, monitorMs);
    monitor.unref?.();
    const heartbeat = setInterval(() => {
      void this.deps.repository.heartbeatJob(job.id, this.now()).catch((error: unknown) => {
        this.deps.logger.warn('Job heartbeat failed', {
          jobId: job.id,
          error: this.errorText(error),
        });
      });
    }, Math.max(100, this.deps.heartbeatMs));
    heartbeat.unref?.();

    let result: AttemptResult;
    try {
      result = await this.deps.runner.execute(job, controller.signal);
    } catch (error) {
      result = {
        kind: 'failure',
        code: 'RUNNER_ERROR',
        message: `Unexpected worker error: ${this.errorText(error)}`,
        retryable: true,
      };
    } finally {
      clearInterval(monitor);
      clearInterval(heartbeat);
      this.controllers.delete(job.id);
    }

    return this.finishAttempt(job, result);
  }

  private async finishAttempt(job: Job, result: AttemptResult): Promise<Job> {
    const now = this.now();
    const retryDelay = Math.min(60000, this.deps.retryBaseMs * 2 ** Math.max(0, job.attempts - 1));
    const retryAt = new Date(now.getTime() + retryDelay);
    const canRetry = job.attempts <= job.maxRetries;
    let outcome: JobAttemptOutcome;
    let retryMessage: string | null = null;

    switch (result.kind) {
      case 'success':
        outcome = { attempts: job.attempts, status: 'succeeded', resultSummary: result.summary, now };
        break;
      case 'cancelled':
        outcome = {
          attempts: job.attempts,
          status: 'cancelled',
          errorCode: 'CANCELLED',
          errorMessage: 'Cancelled by operator',
          now,
        };
        break;
      case 'shutdown':
        outcome = {
          attempts: job.attempts,
          status: 'queued',
          errorCode: 'WORKER_SHUTDOWN',
          errorMessage: 'Worker stopped during the attempt',
          retryAt,
          now,
        };
        retryMessage = 'Worker stopped during the attempt. The job was queued again.';
        break;
      case 'timeout':
        if (canRetry) {
          outcome = {
            attempts: job.attempts,
            status: 'queued',
            errorCode: 'TIMEOUT',
            errorMessage: result.message,
            retryAt,
            now,
          };
          retryMessage = `${result.message}. Retry ${job.attempts} of ${job.maxRetries} scheduled.`;
        } else {
          outcome = {
            attempts: job.attempts,
            status: 'timed_out',
            errorCode: 'TIMEOUT',
            errorMessage: result.message,
            now,
          };
        }
        break;
      case 'failure':
      default: {
        const failure = result as Extract<AttemptResult, { kind: 'failure' }>;
        if (failure.retryable && canRetry) {
          outcome = {
            attempts: job.attempts,
            status: 'queued',
            errorCode: failure.code,
            errorMessage: failure.message,
            retryAt,
            now,
          };
          retryMessage = `${failure.message}. Retry ${job.attempts} of ${job.maxRetries} scheduled.`;
        } else {
          outcome = {
            attempts: job.attempts,
            status: 'failed',
            errorCode: failure.code,
            errorMessage: failure.message,
            now,
          };
        }
        break;
      }
    }

    const updated = await this.deps.repository.finishJobAttempt(job.id, outcome);
    if (retryMessage) {
      try {
        await this.deps.repository.appendJobLog(
          job.id,
          'warn',
          sanitizeText(retryMessage, 1000),
          now,
        );
      } catch (error) {
        this.deps.logger.error('Could not store retry log', {
          jobId: job.id,
          error: this.errorText(error),
        });
      }
    }
    return updated;
  }

  private errorText(error: unknown): string {
    return sanitizeText(error instanceof Error ? error.message : String(error), 500);
  }
}
