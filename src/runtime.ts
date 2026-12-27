import type { FastifyInstance } from 'fastify';
import type { AppConfig } from './core/config.js';
import type { Logger } from './core/logger.js';
import { AdapterRegistry, createDefaultRegistry } from './adapters/index.js';
import { KnowledgeBase } from './knowledge/knowledge-base.js';
import type { PlatformRepository } from './persistence/repository.js';
import { loadProfiles, type ProfileRegistry } from './engine/profiles.js';
import { JobRunner } from './engine/runner.js';
import { Worker } from './engine/worker.js';
import { Scheduler } from './engine/scheduler.js';
import { ScanService } from './engine/scan-service.js';
import { buildApp } from './api/app.js';

export interface RuntimeOptions {
  repository: PlatformRepository;
  logger: Logger;
  adapters?: AdapterRegistry;
  knowledge?: KnowledgeBase;
  baseEnv?: NodeJS.ProcessEnv;
  now?: () => Date;
  buildApi?: boolean;
}

export interface PlatformRuntime {
  config: AppConfig;
  logger: Logger;
  profiles: ProfileRegistry;
  adapters: AdapterRegistry;
  knowledge: KnowledgeBase;
  repository: PlatformRepository;
  runner: JobRunner;
  worker: Worker;
  scheduler: Scheduler;
  scanService: ScanService;
  app: FastifyInstance | null;
}

export function buildRuntime(config: AppConfig, options: RuntimeOptions): PlatformRuntime {
  const adapters = options.adapters ?? createDefaultRegistry();
  const knowledge = options.knowledge ?? KnowledgeBase.loadDefault();
  const profiles = loadProfiles(config.profilesPath);
  const now = options.now ?? (() => new Date());

  const scanService = new ScanService(options.repository, profiles, adapters, config);
  const runner = new JobRunner({
    config,
    repository: options.repository,
    adapters,
    knowledge,
    logger: options.logger,
    baseEnv: options.baseEnv,
    now,
  });
  const worker = new Worker({
    repository: options.repository,
    runner,
    logger: options.logger,
    concurrency: config.workerConcurrency,
    pollMs: config.pollMs,
    heartbeatMs: config.workerHeartbeatMs,
    staleJobMs: config.staleJobMs,
    retryBaseMs: config.retryBaseMs,
    now,
  });
  const scheduler = new Scheduler({
    repository: options.repository,
    scanService,
    logger: options.logger,
    pollMs: config.schedulerPollMs,
    now,
  });
  const app =
    options.buildApi === false
      ? null
      : buildApp({
          config,
          repository: options.repository,
          profiles,
          adapters,
          scanService,
          logger: options.logger,
          now,
        });

  return {
    config,
    logger: options.logger,
    profiles,
    adapters,
    knowledge,
    repository: options.repository,
    runner,
    worker,
    scheduler,
    scanService,
    app,
  };
}
