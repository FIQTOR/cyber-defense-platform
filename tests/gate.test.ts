import assert from 'node:assert/strict';
import test from 'node:test';
import type { Finding, FindingFilter } from '../src/core/types.js';
import type { PlatformRepository } from '../src/persistence/repository.js';
import { failingFindings, isSeverity, listAllJobFindings, waitDeadlineMs } from '../src/engine/gate.js';

function fakeFinding(
  id: string,
  severity: Finding['severity'],
  status: Finding['status'] = 'open',
): Finding {
  return {
    id,
    severity,
    status,
  } as Finding;
}

test('job finding gate reads every page above the 200 finding API limit', async () => {
  const pages = [
    Array.from({ length: 200 }, (_, index) => fakeFinding(`a-${index}`, 'low')),
    Array.from({ length: 200 }, (_, index) => fakeFinding(`b-${index}`, 'low')),
    Array.from({ length: 50 }, (_, index) => fakeFinding(`c-${index}`, index === 49 ? 'critical' : 'low')),
  ];
  const calls: FindingFilter[] = [];
  const repository = {
    async listFindings(filter: FindingFilter): Promise<Finding[]> {
      calls.push(filter);
      return pages[calls.length - 1] ?? [];
    },
  } as unknown as Pick<PlatformRepository, 'listFindings'>;

  const findings = await listAllJobFindings(repository, 'job-1');
  assert.equal(findings.length, 450);
  assert.deepEqual(
    calls.map((filter) => [filter.jobId, filter.limit, filter.offset]),
    [
      ['job-1', 200, 0],
      ['job-1', 200, 200],
      ['job-1', 200, 400],
    ],
  );
  const blocking = failingFindings(findings, 'high');
  assert.equal(blocking.length, 1);
  assert.equal(blocking[0]?.id, 'c-49');

  const triaged = [
    fakeFinding('open-high', 'high', 'open'),
    fakeFinding('confirmed-crit', 'critical', 'confirmed'),
    fakeFinding('fp-crit', 'critical', 'false_positive'),
    fakeFinding('accepted-high', 'high', 'accepted_risk'),
    fakeFinding('resolved-crit', 'critical', 'resolved'),
  ];
  assert.deepEqual(
    failingFindings(triaged, 'high').map((finding) => finding.id),
    ['open-high', 'confirmed-crit'],
  );

  assert.equal(isSeverity('high'), true);
  assert.equal(isSeverity('urgent'), false);
  assert.equal(isSeverity('toString'), false);
});

test('CLI wait deadline covers every attempt timeout and capped retry backoff', () => {
  const manyRetries = waitDeadlineMs({ timeoutMs: 1000, maxRetries: 5 }, 2000);
  const expectedTimeouts = 6 * 1000;
  const expectedBackoff = 2000 + 4000 + 8000 + 16000 + 32000;
  assert.ok(manyRetries >= expectedTimeouts + expectedBackoff);

  const hugeBase = waitDeadlineMs({ timeoutMs: 1000, maxRetries: 2 }, 100000);
  assert.ok(hugeBase >= 3 * 1000 + 2 * 60000);
});
