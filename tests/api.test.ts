import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { createHarness, makeDraft } from './helpers.js';

test('API enforces bearer auth and serves the full scan and triage workflow', async () => {
  const harness = createHarness({ buildApi: true });
  assert.ok(harness.runtime.app);
  const app = harness.runtime.app;
  const auth = { authorization: `Bearer ${harness.config.apiToken}` };
  try {
    const health = await app.inject({ method: 'GET', url: '/healthz' });
    assert.equal(health.statusCode, 200);
    assert.deepEqual(health.json(), { status: 'ok' });

    const noAuth = await app.inject({ method: 'GET', url: '/api/v1/tools' });
    assert.equal(noAuth.statusCode, 401);
    assert.equal(noAuth.json().error.code, 'UNAUTHORIZED');

    const badAuth = await app.inject({
      method: 'GET',
      url: '/api/v1/tools',
      headers: { authorization: 'Bearer wrong-token-that-is-long-enough' },
    });
    assert.equal(badAuth.statusCode, 401);

    const tools = await app.inject({ method: 'GET', url: '/api/v1/tools', headers: auth });
    assert.equal(tools.statusCode, 200);
    assert.equal(tools.headers['x-content-type-options'], 'nosniff');
    assert.equal(tools.headers['cache-control'], 'no-store');
    const toolList = tools.json().tools as Array<Record<string, unknown>>;
    assert.equal(toolList.length, 1);
    assert.equal(toolList[0]?.name, 'fake');
    assert.equal(toolList[0]?.available, true);

    const profiles = await app.inject({ method: 'GET', url: '/api/v1/profiles', headers: auth });
    assert.equal(profiles.statusCode, 200);
    assert.ok((profiles.json().profiles as unknown[]).length >= 6);

    const noAuthScan = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      payload: { profileId: 'fake', target: harness.target },
    });
    assert.equal(noAuthScan.statusCode, 401);

    const draft = makeDraft({
      tool: 'fake',
      asset: harness.target,
      title: 'API-created finding',
      severity: 'high',
      cwe: ['CWE-89'],
    });
    harness.setProvider(() => [draft]);

    const createScan = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth,
      payload: { profileId: 'fake', target: harness.target },
    });
    assert.equal(createScan.statusCode, 202);
    const created = createScan.json();
    assert.equal(created.created, true);
    assert.equal(created.job.status, 'queued');
    const jobId = created.job.id as string;

    const duplicate = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth,
      payload: { profileId: 'fake', target: harness.target },
    });
    assert.equal(duplicate.statusCode, 200);
    assert.equal(duplicate.json().created, false);
    assert.equal(duplicate.json().job.id, jobId);

    const getJob = await app.inject({ method: 'GET', url: `/api/v1/jobs/${jobId}`, headers: auth });
    assert.equal(getJob.statusCode, 200);
    assert.equal(getJob.json().job.id, jobId);

    const run = await harness.runtime.worker.runOnce(new Date(Date.now() + 1000));
    assert.equal(run?.status, 'succeeded');

    const finished = await app.inject({ method: 'GET', url: `/api/v1/jobs/${jobId}`, headers: auth });
    assert.equal(finished.json().job.status, 'succeeded');
    assert.equal(finished.json().job.resultSummary.findingCount, 1);

    const logs = await app.inject({ method: 'GET', url: `/api/v1/jobs/${jobId}/logs`, headers: auth });
    assert.equal(logs.statusCode, 200);
    assert.ok((logs.json().logs as unknown[]).length > 0);

    const findingsResponse = await app.inject({
      method: 'GET',
      url: `/api/v1/findings?severity=high&tool=fake&jobId=${jobId}`,
      headers: auth,
    });
    assert.equal(findingsResponse.statusCode, 200);
    const findings = findingsResponse.json().findings as Array<Record<string, unknown>>;
    assert.equal(findings.length, 1);
    const findingId = findings[0]?.id as string;
    assert.equal(findings[0]?.status, 'open');
    assert.equal(findings[0]?.verificationStatus, 'unverified');
    assert.deepEqual(findings[0]?.asvs, ['V1.2.4']);

    const findingResponse = await app.inject({
      method: 'GET',
      url: `/api/v1/findings/${findingId}`,
      headers: auth,
    });
    assert.equal(findingResponse.statusCode, 200);
    assert.equal(findingResponse.json().finding.id, findingId);

    const missingNote = await app.inject({
      method: 'PATCH',
      url: `/api/v1/findings/${findingId}/status`,
      headers: auth,
      payload: { status: 'false_positive', actor: 'analyst@example.test' },
    });
    assert.equal(missingNote.statusCode, 400);
    assert.equal(missingNote.json().error.code, 'NOTE_REQUIRED');

    const confirm = await app.inject({
      method: 'PATCH',
      url: `/api/v1/findings/${findingId}/status`,
      headers: auth,
      payload: { status: 'confirmed', actor: 'analyst@example.test', note: 'Reproduced.' },
    });
    assert.equal(confirm.statusCode, 200);
    assert.equal(confirm.json().finding.status, 'confirmed');
    assert.equal(confirm.json().finding.verificationStatus, 'human_confirmed');

    const falsePositive = await app.inject({
      method: 'PATCH',
      url: `/api/v1/findings/${findingId}/status`,
      headers: auth,
      payload: { status: 'false_positive', actor: 'analyst@example.test', note: 'Test data.' },
    });
    assert.equal(falsePositive.statusCode, 200);
    assert.equal(falsePositive.json().finding.verificationStatus, 'unverified');

    const history = await app.inject({
      method: 'GET',
      url: `/api/v1/findings/${findingId}/history`,
      headers: auth,
    });
    assert.equal(history.statusCode, 200);
    assert.deepEqual(
      (history.json().history as Array<Record<string, unknown>>).map((entry) => entry.toStatus),
      ['open', 'confirmed', 'false_positive'],
    );

    const badProfile = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth,
      payload: { profileId: 'does-not-exist', target: harness.target },
    });
    assert.equal(badProfile.statusCode, 400);
    assert.equal(badProfile.json().error.code, 'UNKNOWN_PROFILE');

    const escapedTarget = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth,
      payload: { profileId: 'fake', target: '/etc' },
    });
    assert.equal(escapedTarget.statusCode, 400);
    assert.equal(escapedTarget.json().error.code, 'TARGET_NOT_ALLOWED');

    const badJson = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: { ...auth, 'content-type': 'application/json' },
      payload: '{"profileId":',
    });
    assert.equal(badJson.statusCode, 400);
    assert.equal(badJson.json().error.code, 'INVALID_JSON');
  } finally {
    await harness.close();
  }
});

test('API supports cancellation, schedules, reports, filters, and route errors', async () => {
  const harness = createHarness({ buildApi: true });
  assert.ok(harness.runtime.app);
  const app = harness.runtime.app;
  const auth = { authorization: `Bearer ${harness.config.apiToken}` };
  try {
    const queued = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth,
      payload: { profileId: 'fake-cancel', target: harness.target },
    });
    assert.equal(queued.statusCode, 202);
    const jobId = queued.json().job.id as string;

    const cancel = await app.inject({ method: 'POST', url: `/api/v1/jobs/${jobId}/cancel`, headers: auth });
    assert.equal(cancel.statusCode, 200);
    assert.equal(cancel.json().changed, true);
    assert.equal(cancel.json().job.status, 'cancelled');
    assert.equal(cancel.json().job.errorCode, 'CANCELLED');

    const cancelAgain = await app.inject({ method: 'POST', url: `/api/v1/jobs/${jobId}/cancel`, headers: auth });
    assert.equal(cancelAgain.statusCode, 200);
    assert.equal(cancelAgain.json().changed, false);

    const missingJob = await app.inject({ method: 'GET', url: '/api/v1/jobs/00000000-0000-4000-8000-000000000000', headers: auth });
    assert.equal(missingJob.statusCode, 404);
    assert.equal(missingJob.json().error.code, 'JOB_NOT_FOUND');

    const invalidJobId = await app.inject({ method: 'GET', url: '/api/v1/jobs/not-a-uuid', headers: auth });
    assert.equal(invalidJobId.statusCode, 404);

    harness.setProvider(() => [makeDraft({ tool: 'fake', asset: harness.target, dedupeHint: 'report' })]);
    const scan = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth,
      payload: { profileId: 'fake', target: harness.target },
    });
    assert.equal(scan.statusCode, 202);
    await harness.runtime.worker.runOnce(new Date(Date.now() + 1000));

    const summary = await app.inject({ method: 'GET', url: '/api/v1/reports/summary', headers: auth });
    assert.equal(summary.statusCode, 200);
    assert.equal(summary.json().summary.totalFindings, 1);
    assert.equal(summary.json().summary.bySeverity.high, 1);
    assert.equal(summary.json().summary.byTool.fake, 1);
    assert.equal(summary.json().summary.openBySeverity.high, 1);
    assert.equal(summary.json().summary.totalJobs, 2);
    assert.equal(summary.json().summary.jobsByStatus.succeeded, 1);
    assert.equal(summary.json().summary.jobsByStatus.cancelled, 1);

    const allTimeSummary = await app.inject({
      method: 'GET',
      url: '/api/v1/reports/summary?since=2000-01-01T00:00:00Z',
      headers: auth,
    });
    assert.equal(allTimeSummary.statusCode, 200);
    assert.equal(allTimeSummary.json().summary.totalFindings, 1);

    const reversedRange = await app.inject({
      method: 'GET',
      url: '/api/v1/reports/summary?since=2099-01-01T00:00:00Z',
      headers: auth,
    });
    assert.equal(reversedRange.statusCode, 400);
    assert.equal(reversedRange.json().error.code, 'INVALID_REPORT_RANGE');

    const badDate = await app.inject({
      method: 'GET',
      url: '/api/v1/reports/summary?since=tomorrow',
      headers: auth,
    });
    assert.equal(badDate.statusCode, 400);

    const looseDate = await app.inject({
      method: 'GET',
      url: '/api/v1/reports/summary?since=2025',
      headers: auth,
    });
    assert.equal(looseDate.statusCode, 400);

    const badLimit = await app.inject({
      method: 'GET',
      url: '/api/v1/findings?limit=1e2',
      headers: auth,
    });
    assert.equal(badLimit.statusCode, 400);

    const badFilter = await app.inject({ method: 'GET', url: '/api/v1/findings?severity=urgent', headers: auth });
    assert.equal(badFilter.statusCode, 400);

    const createdSchedule = await app.inject({
      method: 'POST',
      url: '/api/v1/schedules',
      headers: auth,
      payload: { name: 'hourly fake', profileId: 'fake', target: harness.target, intervalSeconds: 3600 },
    });
    assert.equal(createdSchedule.statusCode, 201);
    const scheduleId = createdSchedule.json().schedule.id as string;
    assert.equal(createdSchedule.json().schedule.enabled, true);

    const invalidSchedule = await app.inject({
      method: 'POST',
      url: '/api/v1/schedules',
      headers: auth,
      payload: { name: 'too fast', profileId: 'fake', target: harness.target, intervalSeconds: 10 },
    });
    assert.equal(invalidSchedule.statusCode, 400);
    assert.equal(invalidSchedule.json().error.code, 'INVALID_SCHEDULE');

    const listSchedules = await app.inject({ method: 'GET', url: '/api/v1/schedules', headers: auth });
    assert.equal(listSchedules.statusCode, 200);
    assert.equal(listSchedules.json().schedules.length, 1);

    const removed = await app.inject({ method: 'DELETE', url: `/api/v1/schedules/${scheduleId}`, headers: auth });
    assert.equal(removed.statusCode, 204);
    const removedAgain = await app.inject({ method: 'DELETE', url: `/api/v1/schedules/${scheduleId}`, headers: auth });
    assert.equal(removedAgain.statusCode, 404);

    const notFound = await app.inject({ method: 'GET', url: '/api/v1/unknown', headers: auth });
    assert.equal(notFound.statusCode, 404);
    assert.equal(notFound.json().error.code, 'NOT_FOUND');
  } finally {
    await harness.close();
  }
});

test('API stores and serves retained job artifacts by listed name only', async () => {
  const harness = createHarness({ buildApi: true });
  assert.ok(harness.runtime.app);
  const app = harness.runtime.app;
  const auth = { authorization: `Bearer ${harness.config.apiToken}` };
  try {
    const queued = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth,
      payload: { profileId: 'fake-artifact', target: harness.target },
    });
    assert.equal(queued.statusCode, 202);
    const jobId = queued.json().job.id as string;
    const run = await harness.runtime.worker.runOnce(new Date(Date.now() + 1000));
    assert.equal(run?.status, 'succeeded');
    assert.equal(run?.resultSummary?.artifacts.length, 1);
    const artifact = run!.resultSummary!.artifacts[0]!;
    assert.equal(artifact.name, 'fake-artifact.json');
    assert.equal(artifact.bytes, JSON.stringify({ ok: true }).length);
    assert.match(artifact.sha256, /^[0-9a-f]{64}$/);

    const download = await app.inject({
      method: 'GET',
      url: `/api/v1/jobs/${jobId}/artifacts/fake-artifact.json`,
      headers: auth,
    });
    assert.equal(download.statusCode, 200);
    assert.equal(download.headers['content-type'], 'application/json');
    assert.match(download.headers['content-disposition'] ?? '', /attachment; filename="fake-artifact.json"/);
    assert.deepEqual(download.json(), { ok: true });

    const unlisted = await app.inject({
      method: 'GET',
      url: `/api/v1/jobs/${jobId}/artifacts/other.json`,
      headers: auth,
    });
    assert.equal(unlisted.statusCode, 404);
    assert.equal(unlisted.json().error.code, 'ARTIFACT_NOT_FOUND');

    const noAuth = await app.inject({
      method: 'GET',
      url: `/api/v1/jobs/${jobId}/artifacts/fake-artifact.json`,
    });
    assert.equal(noAuth.statusCode, 401);

    const workDir = path.join(harness.config.artifactDir, 'work', jobId);
    assert.equal(fs.existsSync(workDir), false, 'work directory is removed after the attempt');
  } finally {
    await harness.close();
  }
});
