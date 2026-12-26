import pg from 'pg';
import { PostgresRepository } from './postgres.js';
import { runMigrations } from './migrate.js';

export * from './repository.js';
export * from './memory.js';
export * from './postgres.js';
export * from './migrate.js';

export function createPostgresPool(databaseUrl: string): pg.Pool {
  return new pg.Pool({
    connectionString: databaseUrl,
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000,
  });
}

export async function createPostgresRepository(
  databaseUrl: string,
  options: { migrate?: boolean; migrationsDir?: string } = {},
): Promise<{ repository: PostgresRepository; pool: pg.Pool }> {
  const pool = createPostgresPool(databaseUrl);
  if (options.migrate) {
    await runMigrations(pool, options.migrationsDir);
  }
  return { repository: new PostgresRepository(pool), pool };
}
