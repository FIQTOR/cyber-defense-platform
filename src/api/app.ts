import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import type { AppConfig } from '../core/config.js';
import { AppError, badRequest, notFound, unauthorized } from '../core/errors.js';
import type { Logger } from '../core/logger.js';
import { sanitizeText } from '../core/redaction.js';
import type {
  FindingFilter,
  FindingStatus,
  JobFilter,
  JobStatus,
  Severity,
} from '../core/types.js';
import type { PlatformRepository } from '../persistence/repository.js';
import type { AdapterRegistry } from '../adapters/index.js';
import type { ProfileRegistry } from '../engine/profiles.js';
import type { ScanService } from '../engine/scan-service.js';
import { checkBinary } from '../engine/tool-status.js';

export interface ApiDependencies {
  config: AppConfig;
  repository: PlatformRepository;
  profiles: ProfileRegistry;
  adapters: AdapterRegistry;
  scanService: ScanService;
  logger: Logger;
  now?: () => Date;
}

const JOB_STATUSES: readonly JobStatus[] = [
  'queued',
  'running',
  'succeeded',
  'failed',
  'timed_out',
  'cancelled',
];
const FINDING_STATUSES: readonly FindingStatus[] = [
  'open',
  'confirmed',
  'false_positive',
  'accepted_risk',
  'resolved',
];
const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function bodyRecord(request: FastifyRequest): Record<string, unknown> {
  if (!isRecord(request.body)) {
    throw badRequest('INVALID_BODY', 'Request body must be a JSON object');
  }
  return request.body;
}

function queryValue(query: unknown, name: string): string | undefined {
  if (!isRecord(query)) {
    return undefined;
  }
  const value = query[name];
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw badRequest('INVALID_QUERY', `Query parameter ${name} must be a single string`);
  }
  const trimmed = value.trim();
  return trimmed.length === 0 ? undefined : trimmed;
}

function optionalString(body: Record<string, unknown>, name: string): string | undefined {
  const value = body[name];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw badRequest('INVALID_BODY', `${name} must be a string`);
  }
  return value;
}

function requiredString(body: Record<string, unknown>, name: string): string {
  const value = optionalString(body, name);
  if (value === undefined || value.trim().length === 0) {
    throw badRequest('INVALID_BODY', `${name} is required`);
  }
  return value;
}

function parseLimitOffset(query: unknown): { limit: number; offset: number } {
  const rawLimit = queryValue(query, 'limit');
  const rawOffset = queryValue(query, 'offset');
  if (rawLimit !== undefined && !/^\d+$/.test(rawLimit)) {
    throw badRequest('INVALID_QUERY', 'limit must be an integer from 1 to 200');
  }
  if (rawOffset !== undefined && !/^\d+$/.test(rawOffset)) {
    throw badRequest('INVALID_QUERY', 'offset must be a non-negative integer');
  }
  const limit = rawLimit === undefined ? 50 : Number(rawLimit);
  const offset = rawOffset === undefined ? 0 : Number(rawOffset);
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
    throw badRequest('INVALID_QUERY', 'limit must be an integer from 1 to 200');
  }
  if (!Number.isInteger(offset) || offset < 0) {
    throw badRequest('INVALID_QUERY', 'offset must be a non-negative integer');
  }
  return { limit, offset };
}

const ISO_DATE_PATTERN =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?)?$/;

function parseDateQuery(query: unknown, name: string): Date | undefined {
  const value = queryValue(query, name);
  if (value === undefined) {
    return undefined;
  }
  if (!ISO_DATE_PATTERN.test(value)) {
    throw badRequest('INVALID_QUERY', `${name} must be an ISO date or date-time`);
  }
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) {
    throw badRequest('INVALID_QUERY', `${name} must be an ISO date or date-time`);
  }
  return new Date(parsed);
}

function parseEnumQuery<T extends string>(
  query: unknown,
  name: string,
  allowed: readonly T[],
): T | undefined {
  const value = queryValue(query, name);
  if (value === undefined) {
    return undefined;
  }
  if (!allowed.includes(value as T)) {
    throw badRequest('INVALID_QUERY', `${name} must be one of: ${allowed.join(', ')}`);
  }
  return value as T;
}

function parseFindingFilter(query: unknown): FindingFilter {
  const { limit, offset } = parseLimitOffset(query);
  return {
    status: parseEnumQuery(query, 'status', FINDING_STATUSES),
    severity: parseEnumQuery(query, 'severity', SEVERITIES),
    tool: queryValue(query, 'tool'),
    asset: queryValue(query, 'asset'),
    cve: queryValue(query, 'cve'),
    profileId: queryValue(query, 'profileId'),
    jobId: queryValue(query, 'jobId'),
    limit,
    offset,
  };
}

function parseJobFilter(query: unknown): JobFilter {
  const { limit, offset } = parseLimitOffset(query);
  return {
    status: parseEnumQuery(query, 'status', JOB_STATUSES),
    profileId: queryValue(query, 'profileId'),
    limit,
    offset,
  };
}

function secureEqual(provided: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(provided).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

export function buildApp(deps: ApiDependencies): FastifyInstance {
  const { config, repository, profiles, adapters, scanService, logger } = deps;
  const now = deps.now ?? (() => new Date());
  const app = Fastify({
    logger: false,
    bodyLimit: 1024 * 1024,
    genReqId: () => crypto.randomUUID(),
  });

  app.addHook('onRequest', async (request, reply) => {
    const pathOnly = request.url.split('?')[0];
    if (pathOnly === '/healthz') {
      return;
    }
    const header = request.headers.authorization;
    if (typeof header !== 'string' || !header.startsWith('Bearer ')) {
      throw unauthorized();
    }
    const provided = header.slice('Bearer '.length).trim();
    if (!provided || !secureEqual(provided, config.apiToken)) {
      throw unauthorized('Invalid bearer token');
    }
  });

  app.addHook('onSend', async (_request, reply, payload) => {
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Cache-Control', 'no-store');
    reply.header('Referrer-Policy', 'no-referrer');
    return payload;
  });

  app.addHook('onResponse', async (request, reply) => {
    logger.info('http_request', {
      requestId: request.id,
      method: request.method,
      route: request.routeOptions.url ?? 'unknown',
      statusCode: reply.statusCode,
      durationMs: Math.round(reply.elapsedTime),
    });
  });

  app.setErrorHandler((error, request, reply) => {
    const mapped = mapError(error);
    if (mapped.statusCode >= 500) {
      logger.error('request_failed', {
        requestId: request.id,
        code: mapped.code,
        error:
          error instanceof Error
            ? sanitizeText(error.message, 500)
            : 'unknown error',
      });
    }
    const body: Record<string, unknown> = {
      error: {
        code: mapped.code,
        message: mapped.message,
      },
    };
    if (mapped.details !== undefined) {
      body.error = { ...(body.error as Record<string, unknown>), details: mapped.details };
    }
    void reply.code(mapped.statusCode).send(body);
  });

  app.setNotFoundHandler((_request, reply) => {
    void reply.code(404).send({ error: { code: 'NOT_FOUND', message: 'Route not found' } });
  });

  app.get('/healthz', async (_request, reply) => {
    try {
      await repository.ping();
      return { status: 'ok' };
    } catch {
      return reply.code(503).send({ status: 'unavailable' });
    }
  });

  app.get('/api/v1/tools', async () => {
    return {
      tools: adapters.list().map((adapter) => {
        const status = checkBinary(adapter.metadata.binary);
        return {
          ...adapter.metadata,
          available: status.available,
          resolvedPath: status.resolvedPath,
        };
      }),
    };
  });

  app.get('/api/v1/profiles', async () => {
    return { profiles: profiles.list() };
  });

  app.post('/api/v1/scans', async (request, reply) => {
    const body = bodyRecord(request);
    const profileId = requiredString(body, 'profileId');
    const target = optionalString(body, 'target');
    const result = await scanService.enqueue({
      profileId,
      target,
      source: 'api',
      requestedBy: 'api',
      now: now(),
    });
    return reply.code(result.created ? 202 : 200).send({ job: result.job, created: result.created });
  });

  app.get('/api/v1/jobs', async (request) => {
    const filter = parseJobFilter(request.query);
    return { jobs: await repository.listJobs(filter) };
  });

  app.get<{ Params: { id: string } }>('/api/v1/jobs/:id', async (request) => {
    const job = await repository.getJob(request.params.id);
    if (!job) {
      throw notFound('JOB_NOT_FOUND', 'Job not found');
    }
    return { job };
  });

  app.get<{ Params: { id: string } }>('/api/v1/jobs/:id/logs', async (request) => {
    const job = await repository.getJob(request.params.id);
    if (!job) {
      throw notFound('JOB_NOT_FOUND', 'Job not found');
    }
    return { logs: await repository.listJobLogs(job.id) };
  });

  app.post<{ Params: { id: string } }>('/api/v1/jobs/:id/cancel', async (request) => {
    const result = await repository.requestCancel(request.params.id, now());
    if (!result) {
      throw notFound('JOB_NOT_FOUND', 'Job not found');
    }
    return result;
  });

  app.get<{ Params: { id: string; name: string } }>(
    '/api/v1/jobs/:id/artifacts/:name',
    async (request, reply) => {
      const job = await repository.getJob(request.params.id);
      if (!job) {
        throw notFound('JOB_NOT_FOUND', 'Job not found');
      }
      const artifact = job.resultSummary?.artifacts.find((item) => item.name === request.params.name);
      if (!artifact) {
        throw notFound('ARTIFACT_NOT_FOUND', 'Artifact not found');
      }
      if (path.basename(artifact.name) !== artifact.name || path.basename(request.params.name) !== request.params.name) {
        throw notFound('ARTIFACT_NOT_FOUND', 'Artifact not found');
      }
      const artifactDir = path.join(config.artifactDir, 'artifacts', job.id);
      const filePath = path.join(artifactDir, artifact.name);
      let content: Buffer;
      try {
        const stats = await fs.lstat(filePath);
        if (!stats.isFile()) {
          throw notFound('ARTIFACT_NOT_FOUND', 'Artifact file is not available');
        }
        const realDir = await fs.realpath(artifactDir);
        const realFile = await fs.realpath(filePath);
        if (realFile !== realDir && !realFile.startsWith(`${realDir}${path.sep}`)) {
          throw notFound('ARTIFACT_NOT_FOUND', 'Artifact file is not available');
        }
        content = await fs.readFile(realFile);
      } catch {
        throw notFound('ARTIFACT_NOT_FOUND', 'Artifact file is not available');
      }
      const safeHeaderName = artifact.name.replace(/[\r\n"\\]/g, '_');
      reply.header('Content-Disposition', `attachment; filename="${safeHeaderName}"`);
      return reply.type(artifact.mediaType).send(content);
    },
  );

  app.get('/api/v1/findings', async (request) => {
    const filter = parseFindingFilter(request.query);
    return { findings: await repository.listFindings(filter) };
  });

  app.get<{ Params: { id: string } }>('/api/v1/findings/:id', async (request) => {
    const finding = await repository.getFinding(request.params.id);
    if (!finding) {
      throw notFound('FINDING_NOT_FOUND', 'Finding not found');
    }
    return { finding };
  });

  app.get<{ Params: { id: string } }>('/api/v1/findings/:id/history', async (request) => {
    const finding = await repository.getFinding(request.params.id);
    if (!finding) {
      throw notFound('FINDING_NOT_FOUND', 'Finding not found');
    }
    return { history: await repository.getFindingHistory(finding.id) };
  });

  app.patch<{ Params: { id: string } }>('/api/v1/findings/:id/status', async (request) => {
    const body = bodyRecord(request);
    const status = requiredString(body, 'status');
    const note = optionalString(body, 'note');
    const actor = optionalString(body, 'actor') ?? 'api';
    const result = await scanService.updateFindingStatus({
      findingId: request.params.id,
      status,
      actor,
      note,
      now: now(),
    });
    return result;
  });

  app.get('/api/v1/schedules', async () => {
    return { schedules: await repository.listSchedules() };
  });

  app.post('/api/v1/schedules', async (request, reply) => {
    const body = bodyRecord(request);
    const name = requiredString(body, 'name');
    const profileId = requiredString(body, 'profileId');
    const target = optionalString(body, 'target');
    const intervalSeconds = body.intervalSeconds;
    if (typeof intervalSeconds !== 'number' || !Number.isInteger(intervalSeconds)) {
      throw badRequest('INVALID_SCHEDULE', 'intervalSeconds must be an integer');
    }
    const enabled = body.enabled;
    if (enabled !== undefined && typeof enabled !== 'boolean') {
      throw badRequest('INVALID_SCHEDULE', 'enabled must be a boolean');
    }
    const schedule = await scanService.createSchedule({
      name,
      profileId,
      target,
      intervalSeconds,
      enabled,
      now: now(),
    });
    return reply.code(201).send({ schedule });
  });

  app.delete<{ Params: { id: string } }>('/api/v1/schedules/:id', async (request, reply) => {
    const deleted = await repository.deleteSchedule(request.params.id);
    if (!deleted) {
      throw notFound('SCHEDULE_NOT_FOUND', 'Schedule not found');
    }
    return reply.code(204).send();
  });

  app.get('/api/v1/reports/summary', async (request) => {
    const since = parseDateQuery(request.query, 'since');
    const until = parseDateQuery(request.query, 'until');
    return {
      summary: await scanService.report({ since: since ?? null, until: until ?? now() }),
    };
  });

  return app;
}

function mapError(error: unknown): AppError {
  if (error instanceof AppError) {
    return error;
  }
  if (typeof error === 'object' && error !== null) {
    const candidate = error as { statusCode?: number; code?: string; message?: string };
    if (candidate.statusCode === 400) {
      return new AppError(400, candidate.code === 'FST_ERR_CTP_INVALID_JSON_BODY' ? 'INVALID_JSON' : 'BAD_REQUEST', 'Invalid request');
    }
    if (candidate.statusCode === 413) {
      return new AppError(413, 'PAYLOAD_TOO_LARGE', 'Request body is too large');
    }
    if (candidate.statusCode === 415) {
      return new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Content-Type must be application/json');
    }
  }
  return new AppError(500, 'INTERNAL_ERROR', 'An unexpected error occurred');
}
