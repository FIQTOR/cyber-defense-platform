import type { Logger } from '../core/logger.js';
import { sanitizeText } from '../core/redaction.js';
import type { PlatformRepository } from '../persistence/repository.js';
import type { ScanService } from './scan-service.js';

export interface SchedulerDependencies {
  repository: PlatformRepository;
  scanService: ScanService;
  logger: Logger;
  pollMs: number;
  now?: () => Date;
}

export class Scheduler {
  private readonly now: () => Date;
  private timer: NodeJS.Timeout | null = null;
  private tickInFlight: Promise<number> | null = null;

  constructor(private readonly deps: SchedulerDependencies) {
    this.now = deps.now ?? (() => new Date());
  }

  start(): void {
    if (this.timer) {
      return;
    }
    this.timer = setInterval(() => {
      void this.tick().catch((error: unknown) => {
        this.deps.logger.error('Scheduler tick failed', { error: this.errorText(error) });
      });
    }, this.deps.pollMs);
    this.timer.unref?.();
    void this.tick().catch((error: unknown) => {
      this.deps.logger.error('Scheduler tick failed', { error: this.errorText(error) });
    });
  }

  async stop(): Promise<void> {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.tickInFlight) {
      await this.tickInFlight.catch(() => undefined);
    }
  }

  /** Create jobs for due schedules and advance each schedule exactly once. */
  async tick(now: Date = this.now()): Promise<number> {
    if (this.tickInFlight) {
      return this.tickInFlight;
    }
    const promise = this.tickInternal(now);
    this.tickInFlight = promise;
    try {
      return await promise;
    } finally {
      if (this.tickInFlight === promise) {
        this.tickInFlight = null;
      }
    }
  }

  private async tickInternal(now: Date): Promise<number> {
    const due = await this.deps.repository.listDueSchedules(now, 50);
    let createdCount = 0;
    for (const schedule of due) {
      const nextRunAt = new Date(now.getTime() + schedule.intervalSeconds * 1000);
      let jobId: string | null = null;
      let createdThis = false;
      try {
        const { job, created } = await this.deps.scanService.enqueue({
          profileId: schedule.profileId,
          target: schedule.target,
          source: 'schedule',
          requestedBy: 'scheduler',
          now,
        });
        jobId = job.id;
        if (created) {
          createdThis = true;
          createdCount += 1;
        }
      } catch (error) {
        // A schedule with an invalid profile or target still advances, otherwise
        // it would retry on every tick forever. The error is logged for the operator.
        this.deps.logger.error('Scheduled scan could not be queued', {
          scheduleId: schedule.id,
          error: this.errorText(error),
        });
      }
      const advanced = await this.deps.repository.advanceSchedule(
        schedule.id,
        now,
        nextRunAt,
        jobId,
      );
      if (advanced && createdThis) {
        this.deps.logger.debug('Schedule advanced', {
          scheduleId: schedule.id,
          jobId,
          nextRunAt: nextRunAt.toISOString(),
        });
      }
    }
    return createdCount;
  }

  private errorText(error: unknown): string {
    return sanitizeText(error instanceof Error ? error.message : String(error), 500);
  }
}
