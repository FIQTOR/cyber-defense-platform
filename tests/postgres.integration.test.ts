import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { createPostgresPool, PostgresRepository, runMigrations } from '../src/persistence/index.js';
import { createHarness, makeDraft } from './helpers.js';

const databaseUrl = process.env.TEST_DATABASE_URL;

test(
  'PostgreSQL repository runs the full lifecycle: dedupe, resolve, reopen, retry, cancel, schedule, summary',
  { skip: databaseUrl ? false : 'TEST_DATABASE_URL is not set' },
  async () => {
    assert.ok(databaseUrl);
    const pool = createPostgresPool(databaseUrl);
    await runMigrations(pool, path.resolve(process.cwd(), 'db', 'migrations'));
    await pool.query('TRUNCATE finding_history, findings, job_logs, schedules, jobs RESTART IDENTITY CASCADE');

    const repository = new PostgresRepository(pool);
    const harness = createHarness({ repository });
    const { runtime, target } = harness;
    const runNow = () => runtime.worker.runOnce(new Date(Date.now() + 2000));

    try {
      assert.equal(await repository.getJob('not-a-uuid'), null);
      assert.equal(await repository.getFinding('not-a-uuid'), null);

      const a = makeDraft({ tool: 'fake', asset: target, ruleId: 'rule-a', dedupeHint: 'a', title: 'Finding A' });
      const b = makeDraft({
        tool: 'fake',
        asset: target,
        ruleId: 'rule-b',
        dedupeHint: 'b',
        title: 'Finding B',
        file: 'src/b.ts',
        cwe: ['CWE-79'],
      });
      let response = [a, b];
      harness.setProvider(() => response);

      const first = await runtime.scanService.enqueue({
        profileId: 'fake',
        target,
        source: 'cli',
        requestedBy: 'pg-test',
      });
      assert.equal(first.created, true);
      const duplicate = await runtime.scanService.enqueue({
        profileId: 'fake',
        target,
        source: 'cli',
        requestedBy: 'pg-test-2',
      });
      assert.equal(duplicate.created, false);
      assert.equal(duplicate.job.id, first.job.id);

      const run1 = await runNow();
      assert.equal(run1?.id, first.job.id);
      assert.equal(run1?.status, 'succeeded');
      assert.equal(run1?.resultSummary?.newFindings, 2);
      let findings = await repository.listFindings({});
      assert.equal(findings.length, 2);
      const findingA = findings.find((finding) => finding.ruleId === 'rule-a');
      const findingB = findings.find((finding) => finding.ruleId === 'rule-b');
      assert.ok(findingA);
      assert.ok(findingB);
      assert.deepEqual(findingA.asvs, ['V1.2.4']);
      assert.deepEqual(findingB.asvs, ['V3.2.3']);
      assert.ok(findingB.references.some((ref) => ref.includes('Cross_Site_Scripting_Prevention')));
      assert.equal((await repository.listFindings({ cve: 'CVE-2099-0001' })).length, 0);
      assert.equal((await repository.listFindings({ severity: 'high', tool: 'fake' })).length, 2);
      assert.equal((await repository.listFindings({ jobId: first.job.id })).length, 2);

      // Repeat without B: A is updated, B is resolved.
      response = [a];
      const second = await runtime.scanService.enqueue({ profileId: 'fake', target, source: 'cli', requestedBy: 'pg-test' });
      const run2 = await runNow();
      assert.equal(run2?.id, second.job.id);
      assert.equal(run2?.resultSummary?.newFindings, 0);
      assert.equal(run2?.resultSummary?.resolvedFindings, 1);
      assert.equal((await repository.getFinding(findingB.id))?.status, 'resolved');
      assert.equal((await repository.getFinding(findingA.id))?.lastJobId, second.job.id);
      assert.equal((await repository.getFinding(findingA.id))?.firstJobId, first.job.id);

      // B returns: reopen with history.
      response = [a, b];
      const third = await runtime.scanService.enqueue({ profileId: 'fake', target, source: 'cli', requestedBy: 'pg-test' });
      const run3 = await runNow();
      assert.equal(run3?.id, third.job.id);
      assert.equal(run3?.resultSummary?.reopenedFindings, 1);
      assert.equal((await repository.getFinding(findingB.id))?.status, 'open');
      let historyB = await repository.getFindingHistory(findingB.id);
      assert.deepEqual(
        historyB.map((entry) => `${entry.fromStatus ?? 'null'}->${entry.toStatus}`),
        ['null->open', 'open->resolved', 'resolved->open'],
      );

      const confirmed = await runtime.scanService.updateFindingStatus({
        findingId: findingA.id,
        status: 'confirmed',
        actor: 'analyst@example.test',
        note: 'Confirmed against staging.',
      });
      assert.equal(confirmed.finding.status, 'confirmed');
      assert.equal(confirmed.finding.verificationStatus, 'human_confirmed');
      const unchanged = await runtime.scanService.updateFindingStatus({
        findingId: findingA.id,
        status: 'confirmed',
        actor: 'analyst@example.test',
        note: 'Duplicate click.',
      });
      assert.equal(unchanged.changed, false);
      const historyA = await repository.getFindingHistory(findingA.id);
      assert.equal(historyA.at(-1)?.toStatus, 'confirmed');
      assert.equal(historyA.at(-1)?.actor, 'analyst@example.test');

      // Retry path.
      const flaky = await runtime.scanService.enqueue({
        profileId: 'fake-flaky',
        target,
        source: 'cli',
        requestedBy: 'pg-test',
      });
      const attempt1 = await runNow();
      assert.equal(attempt1?.id, flaky.job.id);
      assert.equal(attempt1?.status, 'queued');
      assert.equal(attempt1?.attempts, 1);
      assert.equal(attempt1?.errorCode, 'TOOL_EXIT_ERROR');
      const attempt2 = await runNow();
      assert.equal(attempt2?.id, flaky.job.id);
      assert.equal(attempt2?.status, 'succeeded');
      assert.equal(attempt2?.attempts, 2);

      // Queued cancellation.
      const cancellable = await runtime.scanService.enqueue({
        profileId: 'fake-cancel',
        target,
        source: 'cli',
        requestedBy: 'pg-test',
      });
      const cancelled = await repository.requestCancel(cancellable.job.id, new Date());
      assert.equal(cancelled?.changed, true);
      assert.equal(cancelled?.job.status, 'cancelled');
      assert.equal((await repository.requestCancel(cancellable.job.id, new Date()))?.changed, false);

      // A superseded attempt cannot overwrite the newer attempt.
      await runtime.scanService.enqueue({
        profileId: 'fake',
        target,
        source: 'cli',
        requestedBy: 'pg-superseded-test',
      });
      const firstAttempt = await repository.claimNextJob(new Date(Date.now() + 50_000));
      assert.ok(firstAttempt);
      assert.equal(firstAttempt.status, 'running');
      const expiredAt = new Date(Date.parse(firstAttempt.startedAt!) + 300_001);
      assert.equal(await repository.recoverStaleJobs(expiredAt, 300_000), 1);
      const secondAttempt = await repository.claimNextJob(expiredAt);
      assert.equal(secondAttempt?.id, firstAttempt.id);
      assert.equal(secondAttempt?.attempts, firstAttempt.attempts + 1);
      await assert.rejects(
        repository.finishJobAttempt(firstAttempt.id, {
          attempts: firstAttempt.attempts,
          status: 'succeeded',
          resultSummary: {
            findingCount: 0,
            newFindings: 0,
            reopenedFindings: 0,
            resolvedFindings: 0,
            artifacts: [],
          },
          now: expiredAt,
        }),
        /no longer the active attempt/,
      );
      assert.equal((await repository.getJob(firstAttempt.id))?.status, 'running');
      const finishedSecond = await repository.finishJobAttempt(secondAttempt!.id, {
        attempts: secondAttempt!.attempts,
        status: 'succeeded',
        resultSummary: {
          findingCount: 0,
          newFindings: 0,
          reopenedFindings: 0,
          resolvedFindings: 0,
          artifacts: [],
        },
        now: new Date(expiredAt.getTime() + 1000),
      });
      assert.equal(finishedSecond.status, 'succeeded');

      // Schedules.
      const base = new Date();
      const schedule = await runtime.scanService.createSchedule({
        name: 'pg schedule',
        profileId: 'fake',
        target,
        intervalSeconds: 60,
        now: base,
      });
      const due = new Date(base.getTime() + 61_000);
      assert.equal(await runtime.scheduler.tick(due), 1);
      assert.equal(await runtime.scheduler.tick(due), 0);
      const schedules = await repository.listSchedules();
      assert.equal(schedules.length, 1);
      assert.equal(schedules[0]?.id, schedule.id);
      assert.equal(schedules[0]?.nextRunAt, new Date(due.getTime() + 60_000).toISOString());
      const scheduledJobs = await repository.listJobs({ profileId: 'fake' });
      const scheduledJob = scheduledJobs.find((job) => job.source === 'schedule');
      assert.ok(scheduledJob);
      assert.equal(scheduledJob.status, 'queued');
      assert.equal(await repository.deleteSchedule(schedule.id), true);
      assert.equal(await repository.deleteSchedule(schedule.id), false);

      const logs = await repository.listJobLogs(first.job.id);
      assert.ok(logs.length >= 2);
      assert.ok(logs.every((entry) => entry.jobId === first.job.id));

      const summary = await repository.reportSummary({ since: null, until: new Date(Date.now() + 5000) });
      assert.equal(summary.totalFindings, 2);
      assert.equal(summary.byTool.fake, 2);
      assert.equal(summary.byStatus.open, 1);
      assert.equal(summary.byStatus.confirmed, 1);
      assert.ok(summary.totalJobs >= 5);
      assert.equal(summary.jobsByStatus.cancelled, 1);
      assert.ok(summary.jobsByStatus.succeeded >= 4);

      const emptyPeriod = await repository.reportSummary({
        since: new Date(Date.now() + 86_400_000),
        until: new Date(Date.now() + 172_800_000),
      });
      assert.equal(emptyPeriod.totalFindings, 0);
      assert.equal(emptyPeriod.totalJobs, 0);

      // Job listing and filtering.
      const succeededJobs = await repository.listJobs({ status: 'succeeded', limit: 2 });
      assert.equal(succeededJobs.length, 2);
      assert.ok(succeededJobs.every((job) => job.status === 'succeeded'));

      // Cancel the earlier queued scheduled job so the next claim targets fake-exit.
      await repository.requestCancel(scheduledJob.id, new Date());

      // Stale running-job lease recovery.
      const staleQueued = await runtime.scanService.enqueue({
        profileId: 'fake-exit',
        target,
        source: 'cli',
        requestedBy: 'pg-stale-test',
      });
      const claimedStale = await repository.claimNextJob(new Date(Date.now() + 30_000_000));
      assert.ok(claimedStale);
      assert.equal(claimedStale.id, staleQueued.job.id);
      assert.equal(claimedStale.status, 'running');
      const heartbeatAt = new Date(Date.parse(claimedStale.startedAt!) + 1000);
      await repository.heartbeatJob(claimedStale.id, heartbeatAt);
      assert.equal(await repository.recoverStaleJobs(new Date(heartbeatAt.getTime() + 299_999), 300_000), 0);
      assert.equal((await repository.getJob(claimedStale.id))?.status, 'running');
      assert.equal(await repository.recoverStaleJobs(new Date(heartbeatAt.getTime() + 300_001), 300_000), 1);
      const recoveredStale = await repository.getJob(claimedStale.id);
      assert.ok(recoveredStale);
      assert.equal(recoveredStale.status, 'failed');
      assert.equal(recoveredStale.errorCode, 'WORKER_LOST');
      assert.equal(recoveredStale.attempts, 1);
      const staleLogs = await repository.listJobLogs(claimedStale.id);
      assert.ok(staleLogs.some((entry) => /heartbeat expired/i.test(entry.message)));

      await repository.ping();
    } finally {
      await harness.close();
    }
  },
);
