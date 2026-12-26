import { loadConfig } from './core/config.js';
import { createLogger } from './core/logger.js';
import { createPostgresRepository } from './persistence/index.js';
import { buildRuntime } from './runtime.js';

async function main(): Promise<void> {
  const config = loadConfig(process.env, { requireApiToken: true });
  const logger = createLogger(config.logLevel);
  const { repository } = await createPostgresRepository(config.databaseUrl);
  const runtime = buildRuntime(config, { repository, logger, buildApi: true });
  if (!runtime.app) {
    throw new Error('API application was not created');
  }

  await runtime.repository.ping();
  await runtime.app.listen({ host: config.host, port: config.port });
  logger.info('API listening', { host: config.host, port: config.port });
  if (config.workerEnabled) {
    runtime.worker.start();
    logger.info('Worker started', { concurrency: config.workerConcurrency });
  }
  if (config.schedulerEnabled) {
    runtime.scheduler.start();
    logger.info('Scheduler started');
  }

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    logger.info('Shutting down', { signal });
    try {
      await runtime.scheduler.stop();
      if (runtime.app) {
        await runtime.app.close();
      }
      await runtime.worker.stop(config.shutdownGraceMs);
    } catch (error) {
      logger.error('Shutdown error', {
        error: error instanceof Error ? error.message : 'unknown error',
      });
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
    `Server failed to start: ${error instanceof Error ? error.message : String(error)}\n`,
  );
  process.exit(1);
});
