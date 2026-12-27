import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { isTerminalJobStatus, type FindingDraft } from '../src/core/types.js';
import { AppError } from '../src/core/errors.js';
import { createHarness, makeDraft, waitFor } from './helpers.js';

function finish(harness: ReturnType<typeof createHarness>) {
  return harness.runtime.worker.runOnce(new Date(Date.now() + 1000));
}

test('a queued job runs once, stores findings, logs, and deduplicates active jobs', async () => {
  const harness = createHarness();
  try {
    const draft = makeDraft({
      tool: 'fake',
      asset: harness.target,
      ruleId: 'fake-sqli',
      title: 'SQL injection',
      cwe: ['CWE-89'],
      remediation: '',
    });
    harness.setProvider(() => [draft]);

    const first = await harness.runtime.scanService.enqueue({
      profileId: 'fake',
      target: harness.target,
      source: 'api',
      requestedBy: 'test',
    });
    assert.equal(first.created, true);
    assert.equal(first.job.status, 'queued');
    assert.equal(first.job.attempts, 0);

    const duplicate = await harness.runtime.scanService.enqueue({
      profileId: 'fake',
      target: harness.target,
      source: 'api',
      requestedBy: 'second-caller',
    });
    assert.equal(duplicate.created, false);
    assert.equal(duplicate.job.id, first.job.id);

    const finished = await finish(harness);
    assert.ok(finished);
    assert.equal(finished.id, first.job.id);
    assert.equal(finished.status, 'succeeded');
    assert.equal(finished.attempts, 1);
    assert.equal(finished.resultSummary?.findingCount, 1);
    assert.equal(finished.resultSummary?.newFindings, 1);
    assert.equal(finished.resultSummary?.resolvedFindings, 0);

    const findings = await harness.repository.listFindings({});
    assert.equal(findings.length, 1);
    const finding = findings[0];
    assert.ok(finding);
    assert.equal(finding.tool, 'fake');
    assert.equal(finding.status, 'open');
    assert.equal(finding.verificationStatus, 'unverified');
    assert.equal(finding.asset, harness.target);
    assert.deepEqual(finding.asvs, ['V1.2.4']);
    assert.equal(finding.firstJobId, first.job.id);
    assert.match(finding.remediation, /OWASP Cheat Sheet Series/);
    assert.ok(finding.references.some((ref) => ref.includes('SQL_Injection_Prevention')));

    const history = await harness.repository.getFindingHistory(finding.id);
    assert.equal(history.length, 1);
    assert.equal(history[0]?.fromStatus, null);
    assert.equal(history[0]?.toStatus, 'open');

    const logs = await harness.repository.listJobLogs(first.job.id);
    assert.ok(logs.some((entry) => /Scan finished: 1 findings/.test(entry.message)));

    // Completed jobs no longer block a new job for the same scope.
    const again = await harness.runtime.scanService.enqueue({
      profileId: 'fake',
      target: harness.target,
      source: 'api',
      requestedBy: 'test',
    });
    assert.equal(again.created, true);
    assert.notEqual(again.job.id, first.job.id);
  } finally {
    await harness.close();
  }
});

test('repeated observations deduplicate, disappearances resolve, and reappearances reopen', async () => {
  const harness = createHarness();
  try {
    const a = makeDraft({
      tool: 'fake',
      asset: harness.target,
      ruleId: 'rule-a',
      dedupeHint: 'a',
      title: 'Finding A',
    });
    const b = makeDraft({
      tool: 'fake',
      asset: harness.target,
      ruleId: 'rule-b',
      dedupeHint: 'b',
      title: 'Finding B',
      file: 'src/other.ts',
    });

    let response: FindingDraft[] = [a, b];
    harness.setProvider(() => response);

    const job1 = (
      await harness.runtime.scanService.enqueue({
        profileId: 'fake',
        target: harness.target,
        source: 'cli',
        requestedBy: 'test',
      })
    ).job;
    assert.equal((await finish(harness))?.status, 'succeeded');
    let findings = await harness.repository.listFindings({});
    assert.equal(findings.length, 2);
    const idA = findings.find((finding) => finding.ruleId === 'rule-a')?.id;
    assert.ok(idA);

    // Same two findings again: no duplicates and no "new" findings.
    const job2 = (
      await harness.runtime.scanService.enqueue({
        profileId: 'fake',
        target: harness.target,
        source: 'cli',
        requestedBy: 'test',
      })
    ).job;
    const finished2 = await finish(harness);
    assert.equal(finished2?.status, 'succeeded');
    assert.equal(finished2?.resultSummary?.newFindings, 0);
    assert.equal(finished2?.resultSummary?.findingCount, 2);
    findings = await harness.repository.listFindings({});
    assert.equal(findings.length, 2);
    assert.equal(findings.find((finding) => finding.ruleId === 'rule-a')?.firstJobId, job1.id);
    assert.equal(findings.find((finding) => finding.ruleId === 'rule-a')?.lastJobId, job2.id);

    // Finding B disappears. It becomes resolved; A stays open and points at job3.
    response = [a];
    const job3 = (
      await harness.runtime.scanService.enqueue({
        profileId: 'fake',
        target: harness.target,
        source: 'cli',
        requestedBy: 'test',
      })
    ).job;
    const finished3 = await finish(harness);
    assert.equal(finished3?.status, 'succeeded');
    assert.equal(finished3?.resultSummary?.resolvedFindings, 1);
    findings = await harness.repository.listFindings({});
    assert.equal(findings.find((finding) => finding.ruleId === 'rule-b')?.status, 'resolved');
    assert.equal(findings.find((finding) => finding.ruleId === 'rule-a')?.status, 'open');
    assert.equal(findings.find((finding) => finding.ruleId === 'rule-a')?.lastJobId, job3.id);

    const resolutionHistory = await harness.repository.getFindingHistory(
      findings.find((finding) => finding.ruleId === 'rule-b')!.id,
    );
    assert.equal(resolutionHistory.at(-1)?.fromStatus, 'open');
    assert.equal(resolutionHistory.at(-1)?.toStatus, 'resolved');
    assert.equal(resolutionHistory.at(-1)?.actor, 'system');

    // Finding A disappears, then A returns later: it is reopened with unverified status.
    response = [];
    await harness.runtime.scanService.enqueue({
      profileId: 'fake',
      target: harness.target,
      source: 'cli',
      requestedBy: 'test',
    });
    assert.equal((await finish(harness))?.status, 'succeeded');
    assert.equal((await harness.repository.getFinding(idA))?.status, 'resolved');

    response = [a];
    await harness.runtime.scanService.enqueue({
      profileId: 'fake',
      target: harness.target,
      source: 'cli',
      requestedBy: 'test',
    });
    const reopenedRun = await finish(harness);
    assert.equal(reopenedRun?.status, 'succeeded');
    assert.equal(reopenedRun?.resultSummary?.reopenedFindings, 1);
    const reopened = await harness.repository.getFinding(idA);
    assert.equal(reopened?.status, 'open');
    assert.equal(reopened?.verificationStatus, 'unverified');
    const history = await harness.repository.getFindingHistory(idA);
    assert.deepEqual(
      history.slice(0, 1).map((entry) => [entry.fromStatus, entry.toStatus]),
      [[null, 'open']],
    );
    assert.ok(history.some((entry) => entry.fromStatus === 'open' && entry.toStatus === 'resolved'));
    assert.ok(history.some((entry) => entry.fromStatus === 'resolved' && entry.toStatus === 'open'));
  } finally {
    await harness.close();
  }
});

test('status workflow separates human confirmation from detection verification', async () => {
  const harness = createHarness();
  try {
    harness.setProvider(() => [makeDraft({ tool: 'fake', asset: harness.target, dedupeHint: 'status' })]);
    const job = (
      await harness.runtime.scanService.enqueue({
        profileId: 'fake',
        target: harness.target,
        source: 'api',
        requestedBy: 'test',
      })
    ).job;
    await finish(harness);
    const finding = (await harness.repository.listFindings({ jobId: job.id }))[0];
    assert.ok(finding);

    const confirmed = await harness.runtime.scanService.updateFindingStatus({
      findingId: finding.id,
      status: 'confirmed',
      actor: 'analyst@example.test',
      note: 'Reproduced against staging.',
    });
    assert.equal(confirmed.changed, true);
    assert.equal(confirmed.finding.status, 'confirmed');
    assert.equal(confirmed.finding.verificationStatus, 'human_confirmed');

    const unchanged = await harness.runtime.scanService.updateFindingStatus({
      findingId: finding.id,
      status: 'confirmed',
      actor: 'analyst@example.test',
      note: 'Second click.',
    });
    assert.equal(unchanged.changed, false);

    await assert.rejects(
      harness.runtime.scanService.updateFindingStatus({
        findingId: finding.id,
        status: 'false_positive',
        actor: 'analyst@example.test',
        note: '   ',
      }),
      (error: unknown) => error instanceof AppError && error.code === 'NOTE_REQUIRED',
    );

    const falsePositive = await harness.runtime.scanService.updateFindingStatus({
      findingId: finding.id,
      status: 'false_positive',
      actor: 'analyst@example.test',
      note: 'Test fixture, not production code.',
    });
    assert.equal(falsePositive.finding.status, 'false_positive');
    assert.equal(falsePositive.finding.verificationStatus, 'unverified');

    const history = await harness.repository.getFindingHistory(finding.id);
    assert.deepEqual(
      history.map((entry) => entry.toStatus),
      ['open', 'confirmed', 'false_positive'],
    );
    assert.equal(history[1]?.actor, 'analyst@example.test');
    assert.equal(history[1]?.note, 'Reproduced against staging.');
  } finally {
    await harness.close();
  }
});

test('retryable failures are retried, and final failures and timeouts are recorded', async () => {
  const harness = createHarness();
  try {
    harness.setProvider(() => []);
    const flaky = (
      await harness.runtime.scanService.enqueue({
        profileId: 'fake-flaky',
        target: harness.target,
        source: 'cli',
        requestedBy: 'test',
      })
    ).job;
    const firstAttempt = await finish(harness);
    assert.equal(firstAttempt?.id, flaky.id);
    assert.equal(firstAttempt?.status, 'queued');
    assert.equal(firstAttempt?.attempts, 1);
    assert.equal(firstAttempt?.errorCode, 'TOOL_EXIT_ERROR');
    assert.equal(firstAttempt?.finishedAt, null);
    const retryLogs = await harness.repository.listJobLogs(flaky.id);
    assert.ok(retryLogs.some((entry) => /Retry 1 of 1 scheduled/.test(entry.message)));

    const secondAttempt = await finish(harness);
    assert.equal(secondAttempt?.id, flaky.id);
    assert.equal(secondAttempt?.status, 'succeeded');
    assert.equal(secondAttempt?.attempts, 2);

    const exitJob = (
      await harness.runtime.scanService.enqueue({
        profileId: 'fake-exit',
        target: harness.target,
        source: 'cli',
        requestedBy: 'test',
      })
    ).job;
    const failed = await finish(harness);
    assert.equal(failed?.id, exitJob.id);
    assert.equal(failed?.status, 'failed');
    assert.equal(failed?.attempts, 1);
    assert.equal(failed?.errorCode, 'TOOL_EXIT_ERROR');
    assert.match(failed?.errorMessage ?? '', /Tool exited with code 3/);
    assert.match(failed?.errorMessage ?? '', /\[REDACTED\]/);
    assert.ok(!(failed?.errorMessage ?? '').includes('supersecret'));
    const failureLogs = await harness.repository.listJobLogs(exitJob.id);
    assert.ok(!JSON.stringify(failureLogs).includes('supersecret'));
    assert.ok(failureLogs.some((entry) => /\[REDACTED\]/.test(entry.message)));

    const missingJob = (
      await harness.runtime.scanService.enqueue({
        profileId: 'fake-missing',
        target: harness.target,
        source: 'cli',
        requestedBy: 'test',
      })
    ).job;
    const missing = await finish(harness);
    assert.equal(missing?.id, missingJob.id);
    assert.equal(missing?.status, 'failed');
    assert.equal(missing?.errorCode, 'REPORT_MISSING');

    const hangJob = (
      await harness.runtime.scanService.enqueue({
        profileId: 'fake-hang',
        target: harness.target,
        source: 'cli',
        requestedBy: 'test',
      })
    ).job;
    const started = Date.now();
    const timedOut = await finish(harness);
    assert.equal(timedOut?.id, hangJob.id);
    assert.equal(timedOut?.status, 'timed_out');
    assert.equal(timedOut?.errorCode, 'TIMEOUT');
    assert.ok(Date.now() - started >= 900);
    assert.equal(timedOut?.attempts, 1);
  } finally {
    await harness.close();
  }
});

test('a running job is cancelled after the operator request', async () => {
  const harness = createHarness();
  try {
    const job = (
      await harness.runtime.scanService.enqueue({
        profileId: 'fake-cancel',
        target: harness.target,
        source: 'cli',
        requestedBy: 'test',
      })
    ).job;
    const pending = finish(harness);
    await waitFor(async () => {
      const latest = await harness.repository.getJob(job.id);
      return latest?.status === 'running';
    });
    const cancel = await harness.repository.requestCancel(job.id, new Date());
    assert.equal(cancel?.changed, true);
    assert.equal(cancel?.job.status, 'running');
    assert.ok(cancel?.job.cancelRequestedAt);

    const finished = await pending;
    assert.equal(finished?.id, job.id);
    assert.equal(finished?.status, 'cancelled');
    assert.equal(finished?.errorCode, 'CANCELLED');
    assert.ok(finished?.finishedAt);
    assert.equal(finished?.attempts, 1);
    const logs = await harness.repository.listJobLogs(job.id);
    assert.ok(logs.length > 0);
  } finally {
    await harness.close();
  }
});

test('scheduler creates due jobs once and advances the next run', async () => {
  const harness = createHarness();
  try {
    harness.setProvider(() => [makeDraft({ tool: 'fake', asset: harness.target, dedupeHint: 'scheduled' })]);
    const now = new Date();
    const schedule = await harness.runtime.scanService.createSchedule({
      name: 'nightly test scan',
      profileId: 'fake',
      target: harness.target,
      intervalSeconds: 60,
      now,
    });
    assert.equal(schedule.enabled, true);
    assert.equal(schedule.nextRunAt, new Date(now.getTime() + 60_000).toISOString());

    const notDue = new Date(now.getTime() + 59_000);
    assert.equal(await harness.runtime.scheduler.tick(notDue), 0, 'schedule is not due before nextRunAt');

    const future = new Date(now.getTime() + 120_000);
    assert.equal(await harness.runtime.scheduler.tick(future), 1);
    const jobs = await harness.repository.listJobs({});
    assert.equal(jobs.length, 1);
    assert.equal(jobs[0]?.source, 'schedule');
    assert.equal(jobs[0]?.target, harness.target);

    assert.equal(await harness.runtime.scheduler.tick(future), 0);
    assert.equal((await harness.repository.listJobs({})).length, 1);
    const schedules = await harness.repository.listSchedules();
    assert.equal(schedules[0]?.nextRunAt, new Date(future.getTime() + 60_000).toISOString());
    assert.equal(schedules[0]?.lastJobId, jobs[0]?.id);

    const finished = await harness.runtime.worker.runOnce(new Date(future.getTime() + 1000));
    assert.equal(finished?.id, jobs[0]?.id);
    assert.equal(finished?.status, 'succeeded');

    const deleted = await harness.repository.deleteSchedule(schedule.id);
    assert.equal(deleted, true);
    assert.equal((await harness.repository.listSchedules()).length, 0);
  } finally {
    await harness.close();
  }
});

test('a failed scheduled enqueue keeps the last successful job id', async () => {
  const harness = createHarness();
  try {
    const scheduledTarget = path.join(harness.tmpDir, 'scheduled-target');
    fs.mkdirSync(scheduledTarget);
    const now = new Date();
    const schedule = await harness.runtime.scanService.createSchedule({
      name: 'temporary target schedule',
      profileId: 'fake',
      target: scheduledTarget,
      intervalSeconds: 60,
      now,
    });
    assert.equal(await harness.runtime.scheduler.tick(new Date(now.getTime() + 60_000)), 1);
    const afterFirst = await harness.repository.getSchedule(schedule.id);
    const firstJobId = afterFirst?.lastJobId;
    assert.ok(firstJobId);

    fs.rmSync(scheduledTarget, { recursive: true, force: true });
    assert.equal(await harness.runtime.scheduler.tick(new Date(now.getTime() + 120_000)), 0);
    const afterFailure = await harness.repository.getSchedule(schedule.id);
    assert.equal(afterFailure?.lastJobId, firstJobId);
    assert.equal(afterFailure?.nextRunAt, new Date(now.getTime() + 180_000).toISOString());
  } finally {
    await harness.close();
  }
});

test('overlapping worker ticks do not exceed the concurrency limit', async () => {
  const harness = createHarness({ configOverrides: { workerConcurrency: 2 } });
  harness.setProvider(() => []);
  const now = new Date(Date.now() + 1000);
  let release: (() => void) | null = null;
  try {
    for (const profileId of ['fake', 'fake-artifact', 'fake-missing']) {
      await harness.runtime.scanService.enqueue({
        profileId,
        target: harness.target,
        source: 'cli',
        requestedBy: 'test',
        now,
      });
    }

    const originalClaim = harness.repository.claimNextJob.bind(harness.repository);
    let firstClaim = true;
    let isGated = false;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    harness.repository.claimNextJob = async (claimNow) => {
      const job = await originalClaim(claimNow);
      if (job && firstClaim) {
        firstClaim = false;
        isGated = true;
        await gate;
      }
      return job;
    };

    const firstTick = harness.runtime.worker.tick(now);
    await waitFor(() => isGated);
    assert.equal(await harness.runtime.worker.tick(now), 0, 'an overlapping tick must not claim jobs');
    release?.();
    assert.equal(await firstTick, 2);
    await waitFor(() => harness.runtime.worker.activeCount === 0);

    const jobs = await harness.repository.listJobs({});
    assert.equal(jobs.length, 3);
    assert.equal(jobs.filter((job) => job.attempts > 0).length, 2);
    assert.equal(jobs.filter((job) => job.status === 'queued').length, 1);
  } finally {
    release?.();
    await harness.close();
  }
});

test('worker recovers a stale running job after its heartbeat expires', async () => {
  const harness = createHarness();
  try {
    harness.setProvider(() => []);
    const now = new Date();
    const queued = await harness.runtime.scanService.enqueue({
      profileId: 'fake',
      target: harness.target,
      source: 'cli',
      requestedBy: 'test',
      now,
    });
    const claimed = await harness.repository.claimNextJob(now);
    assert.equal(claimed?.id, queued.job.id);
    assert.equal(claimed?.status, 'running');

    const beforeExpiry = new Date(now.getTime() + harness.config.staleJobMs - 1);
    assert.equal(await harness.runtime.worker.tick(beforeExpiry), 0);
    assert.equal((await harness.repository.getJob(queued.job.id))?.status, 'running');

    const afterExpiry = new Date(now.getTime() + harness.config.staleJobMs + 1);
    assert.equal(await harness.runtime.worker.tick(afterExpiry), 1);
    await waitFor(async () => (await harness.repository.getJob(queued.job.id))?.status === 'succeeded');
    const finished = await harness.repository.getJob(queued.job.id);
    assert.equal(finished?.attempts, 2);
    const logs = await harness.repository.listJobLogs(queued.job.id);
    assert.ok(logs.some((entry) => /heartbeat expired; job queued for retry/i.test(entry.message)));
  } finally {
    await harness.close();
  }
});

test('runOnce recovers a stale job when no background worker exists', async () => {
  const harness = createHarness();
  try {
    harness.setProvider(() => []);
    const now = new Date();
    const queued = await harness.runtime.scanService.enqueue({
      profileId: 'fake',
      target: harness.target,
      source: 'precommit',
      requestedBy: 'test',
      now,
    });
    const claimed = await harness.repository.claimNextJob(now);
    assert.equal(claimed?.id, queued.job.id);

    const afterExpiry = new Date(now.getTime() + harness.config.staleJobMs + 1);
    const finished = await harness.runtime.worker.runOnce(afterExpiry);
    assert.equal(finished?.id, queued.job.id);
    assert.equal(finished?.status, 'succeeded');
    assert.equal(finished?.attempts, 2);
  } finally {
    await harness.close();
  }
});

test('a superseded attempt cannot overwrite the newer attempt', async () => {
  const harness = createHarness();
  try {
    const now = new Date();
    const queued = await harness.runtime.scanService.enqueue({
      profileId: 'fake',
      target: harness.target,
      source: 'cli',
      requestedBy: 'test',
      now,
    });
    const first = await harness.repository.claimNextJob(now);
    assert.equal(first?.id, queued.job.id);
    assert.equal(first?.attempts, 1);

    const afterExpiry = new Date(now.getTime() + harness.config.staleJobMs + 1);
    assert.equal(await harness.repository.recoverStaleJobs(afterExpiry, harness.config.staleJobMs), 1);
    const second = await harness.repository.claimNextJob(afterExpiry);
    assert.equal(second?.id, queued.job.id);
    assert.equal(second?.attempts, 2);

    await assert.rejects(
      harness.repository.finishJobAttempt(first!.id, {
        attempts: first!.attempts,
        status: 'succeeded',
        resultSummary: {
          findingCount: 0,
          newFindings: 0,
          reopenedFindings: 0,
          resolvedFindings: 0,
          artifacts: [],
        },
        now: afterExpiry,
      }),
      /no longer the active attempt/,
    );
    const current = await harness.repository.getJob(first!.id);
    assert.equal(current?.status, 'running');
    assert.equal(current?.attempts, 2);
  } finally {
    await harness.close();
  }
});

test('stale recovery fails final attempts and cancels jobs with a pending cancel request', async () => {
  const harness = createHarness();
  try {
    const now = new Date();
    const exitQueued = await harness.runtime.scanService.enqueue({
      profileId: 'fake-exit',
      target: harness.target,
      source: 'cli',
      requestedBy: 'test',
      now,
    });
    const exitClaimed = await harness.repository.claimNextJob(now);
    assert.equal(exitClaimed?.id, exitQueued.job.id);
    assert.equal(await harness.repository.recoverStaleJobs(new Date(now.getTime() + 1000), 500), 1);
    const exitJob = await harness.repository.getJob(exitQueued.job.id);
    assert.equal(exitJob?.status, 'failed');
    assert.equal(exitJob?.errorCode, 'WORKER_LOST');
    assert.equal(exitJob?.attempts, 1);

    const cancelQueued = await harness.runtime.scanService.enqueue({
      profileId: 'fake-cancel',
      target: harness.target,
      source: 'cli',
      requestedBy: 'test',
      now,
    });
    const cancelClaimed = await harness.repository.claimNextJob(now);
    assert.equal(cancelClaimed?.id, cancelQueued.job.id);
    await harness.repository.requestCancel(cancelQueued.job.id, new Date(now.getTime() + 100));
    assert.equal(await harness.repository.recoverStaleJobs(new Date(now.getTime() + 2000), 500), 1);
    const cancelJob = await harness.repository.getJob(cancelQueued.job.id);
    assert.equal(cancelJob?.status, 'cancelled');
    assert.equal(cancelJob?.errorCode, 'CANCELLED');
  } finally {
    await harness.close();
  }
});

test('worker shutdown requeues an active attempt without losing the job', async () => {
  const harness = createHarness();
  try {
    const job = (
      await harness.runtime.scanService.enqueue({
        profileId: 'fake-shutdown',
        target: harness.target,
        source: 'cli',
        requestedBy: 'test',
      })
    ).job;
    harness.setProvider(() => [makeDraft({ tool: 'fake', asset: harness.target, dedupeHint: 'shutdown' })]);

    // Run the worker loop so stop() owns the active task.
    await harness.runtime.worker.tick(new Date());
    const marker = path.join(harness.config.artifactDir, 'work', `flaky-${job.id}`);
    await waitFor(async () => {
      const latest = await harness.repository.getJob(job.id);
      return latest?.status === 'running' && fs.existsSync(marker);
    });
    await harness.runtime.worker.stop(0);
    const requeued = await harness.repository.getJob(job.id);
    assert.equal(requeued?.status, 'queued');
    assert.equal(requeued?.errorCode, 'WORKER_SHUTDOWN');
    assert.equal(requeued?.attempts, 1);
    assert.equal(isTerminalJobStatus(requeued!.status), false);

    const next = await harness.runtime.worker.runOnce(new Date(Date.now() + 1000));
    assert.equal(next?.id, job.id);
    assert.equal(next?.status, 'succeeded');
    assert.equal(next?.attempts, 2);
  } finally {
    await harness.close();
  }
});

test('stdout exceeding maxOutputBytes terminates the tool and fails with OUTPUT_TOO_LARGE', async () => {
  const harness = createHarness({
    configOverrides: { maxOutputBytes: 4096 },
    profiles: [
      {
        id: 'fake-huge',
        title: 'Fake oversized stdout profile',
        tool: 'fake',
        targetKind: 'path',
        category: 'test',
        timeoutMs: 5000,
        maxRetries: 0,
        autoResolve: false,
        options: { scenario: 'stdout-huge' },
      },
    ],
  });
  try {
    const queued = await harness.runtime.scanService.enqueue({
      profileId: 'fake-huge',
      target: harness.target,
      source: 'cli',
      requestedBy: 'test',
    });
    const finished = await finish(harness);
    assert.equal(finished?.id, queued.job.id);
    assert.equal(finished?.status, 'failed');
    assert.equal(finished?.errorCode, 'OUTPUT_TOO_LARGE');
  } finally {
    await harness.close();
  }
});
