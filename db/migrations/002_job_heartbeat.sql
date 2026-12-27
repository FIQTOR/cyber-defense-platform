ALTER TABLE jobs ADD COLUMN heartbeat_at timestamptz;

-- Backfill jobs that were running when this migration was applied.
UPDATE jobs
SET heartbeat_at = COALESCE(started_at, updated_at)
WHERE status = 'running';

CREATE INDEX jobs_running_heartbeat_idx
  ON jobs (heartbeat_at)
  WHERE status = 'running';
