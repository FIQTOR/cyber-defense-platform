import path from 'node:path';
import type { LogLevel } from './logger.js';

export interface AppConfig {
  databaseUrl: string;
  host: string;
  port: number;
  apiToken: string;
  artifactDir: string;
  allowedRoots: string[];
  allowedHosts: string[];
  allowedRegistries: string[];
  profilesPath: string;
  workerConcurrency: number;
  pollMs: number;
  schedulerPollMs: number;
  workerHeartbeatMs: number;
  staleJobMs: number;
  retryBaseMs: number;
  maxOutputBytes: number;
  maxLogBytes: number;
  toolEnvAllowlist: string[];
  logLevel: LogLevel;
  workerEnabled: boolean;
  schedulerEnabled: boolean;
  shutdownGraceMs: number;
}

const LOG_LEVELS: readonly LogLevel[] = ['debug', 'info', 'warn', 'error'];

export const DEFAULT_TOOL_ENV_ALLOWLIST: readonly string[] = [
  'PATH',
  'HOME',
  'TMPDIR',
  'LANG',
  'LC_ALL',
  'XDG_CACHE_HOME',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'NO_PROXY',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'DOCKER_CONFIG',
  'SEMGREP_CONFIG',
  'TRIVY_CACHE_DIR',
  'TRIVY_USERNAME',
  'TRIVY_PASSWORD',
  'GITLEAKS_CONFIG',
  'TRUFFLEHOG_CONFIG',
];

function parseInteger(
  value: string | undefined,
  fallback: number,
  name: string,
  min: number,
  max: number,
): number {
  if (value === undefined || value === '') {
    return fallback;
  }
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return parsed;
}

function parseBoolean(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value === '') {
    return fallback;
  }
  if (['1', 'true', 'yes', 'on'].includes(value.toLowerCase())) {
    return true;
  }
  if (['0', 'false', 'no', 'off'].includes(value.toLowerCase())) {
    return false;
  }
  throw new Error(`Invalid boolean value: ${value}`);
}

function parseList(value: string | undefined, fallback: string[] = []): string[] {
  if (value === undefined || value.trim() === '') {
    return fallback;
  }
  return value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

export interface LoadConfigOptions {
  requireApiToken?: boolean;
  requireDatabase?: boolean;
  cwd?: string;
}

export function loadConfig(
  env: NodeJS.ProcessEnv = process.env,
  options: LoadConfigOptions = {},
): AppConfig {
  const cwd = options.cwd ?? process.cwd();
  const requireApiToken = options.requireApiToken ?? true;
  const apiToken = env.API_AUTH_TOKEN ?? '';
  if (requireApiToken && apiToken.trim().length < 24) {
    throw new Error('API_AUTH_TOKEN is required and must be at least 24 characters');
  }

  const databaseUrl = env.DATABASE_URL ?? '';
  if ((options.requireDatabase ?? true) && databaseUrl.trim() === '') {
    throw new Error('DATABASE_URL is required');
  }

  const logLevelRaw = (env.LOG_LEVEL ?? 'info').toLowerCase();
  if (!LOG_LEVELS.includes(logLevelRaw as LogLevel)) {
    throw new Error('LOG_LEVEL must be debug, info, warn, or error');
  }

  const workerHeartbeatMs = parseInteger(
    env.WORKER_HEARTBEAT_MS,
    10000,
    'WORKER_HEARTBEAT_MS',
    1000,
    600000,
  );
  const staleJobMs = parseInteger(env.STALE_JOB_MS, 300000, 'STALE_JOB_MS', 5000, 86400000);
  if (staleJobMs < workerHeartbeatMs * 2) {
    throw new Error('STALE_JOB_MS must be at least twice WORKER_HEARTBEAT_MS');
  }

  const allowedRoots = parseList(env.SCAN_ALLOWED_ROOTS, [cwd]).map((root) => path.resolve(root));
  const allowlist = [...DEFAULT_TOOL_ENV_ALLOWLIST, ...parseList(env.TOOL_ENV_PASSTHROUGH)];

  return {
    databaseUrl,
    host: env.API_HOST ?? '127.0.0.1',
    port: parseInteger(env.API_PORT, 8080, 'API_PORT', 1, 65535),
    apiToken,
    artifactDir: path.resolve(env.ARTIFACT_DIR ?? path.join(cwd, 'artifacts')),
    allowedRoots,
    allowedHosts: parseList(env.SCAN_ALLOWED_HOSTS).map((host) => host.toLowerCase()),
    allowedRegistries: parseList(env.SCAN_ALLOWED_REGISTRIES).map((registry) => registry.toLowerCase()),
    profilesPath: path.resolve(env.CDP_PROFILES_PATH ?? path.join(cwd, 'config', 'profiles.json')),
    workerConcurrency: parseInteger(env.WORKER_CONCURRENCY, 2, 'WORKER_CONCURRENCY', 1, 32),
    pollMs: parseInteger(env.WORKER_POLL_MS, 1000, 'WORKER_POLL_MS', 100, 60000),
    schedulerPollMs: parseInteger(env.SCHEDULER_POLL_MS, 5000, 'SCHEDULER_POLL_MS', 250, 300000),
    workerHeartbeatMs,
    staleJobMs,
    retryBaseMs: parseInteger(env.RETRY_BASE_MS, 2000, 'RETRY_BASE_MS', 0, 3600000),
    maxOutputBytes: parseInteger(env.MAX_OUTPUT_BYTES, 32 * 1024 * 1024, 'MAX_OUTPUT_BYTES', 1024, 256 * 1024 * 1024),
    maxLogBytes: parseInteger(env.MAX_LOG_BYTES, 256 * 1024, 'MAX_LOG_BYTES', 1024, 16 * 1024 * 1024),
    toolEnvAllowlist: [...new Set(allowlist)],
    logLevel: logLevelRaw as LogLevel,
    workerEnabled: parseBoolean(env.WORKER_ENABLED, true),
    schedulerEnabled: parseBoolean(env.SCHEDULER_ENABLED, true),
    shutdownGraceMs: parseInteger(env.SHUTDOWN_GRACE_MS, 10000, 'SHUTDOWN_GRACE_MS', 0, 300000),
  };
}

/** Add an optional project-specific tool environment variable name at runtime. */
export function isToolEnvAllowed(name: string, allowlist: string[]): boolean {
  return allowlist.includes(name);
}
