import { loadConfig } from './core/config.js';
import { createLogger } from './core/logger.js';
import { createPostgresRepository } from './persistence/index.js';
import { buildRuntime } from './runtime.js';

async function main(): Promise<void> {
  const config = loadConfig(process.env, { requireApiToken: false });
  const logger = createLogger(config.logLevel);
  const { repository } = await createPostgresRepository(config.databaseUrl);
  const runtime = buildRuntime(config, { repository, logger, buildApi: false });

  await runtime.repository.ping();
  runtime.worker.start();
  if (config.schedulerEnabled) {
    runtime.scheduler.start();
  }
  logger.info('Worker process started', {
    concurrency: config.workerConcurrency,
    schedulerEnabled: config.schedulerEnabled,
  });

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    logger.info('Worker shutting down', { signal });
    try {
      await runtime.scheduler.stop();
      await runtime.worker.stop(config.shutdownGraceMs);
    } finally {
      await runtime.repository.close().catch(() => undefined);
      process.exit(0);
    }
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

main().catch((error: unknown) => {
  process.stderr.write(
    `Worker failed to start: ${error instanceof Error ? error.message : String(error)}\n`,
  );
  process.exit(1);
});
