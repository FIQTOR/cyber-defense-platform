CREATE TABLE jobs (
  id uuid PRIMARY KEY,
  profile_id text NOT NULL,
  tool text NOT NULL,
  target text NOT NULL,
  target_kind text NOT NULL CHECK (target_kind IN ('path', 'git', 'file', 'image', 'url', 'none')),
  status text NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'timed_out', 'cancelled')),
  attempts integer NOT NULL DEFAULT 0,
  max_retries integer NOT NULL CHECK (max_retries BETWEEN 0 AND 5),
  timeout_ms integer NOT NULL,
  scheduled_at timestamptz NOT NULL,
  started_at timestamptz,
  finished_at timestamptz,
  cancel_requested_at timestamptz,
  error_code text,
  error_message text,
  dedupe_key text NOT NULL,
  scope_key text NOT NULL,
  options jsonb NOT NULL DEFAULT '{}'::jsonb,
  auto_resolve boolean NOT NULL DEFAULT false,
  result_summary jsonb,
  source text NOT NULL CHECK (source IN ('api', 'cli', 'schedule', 'precommit')),
  requested_by text NOT NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);

CREATE UNIQUE INDEX jobs_active_dedupe_key
  ON jobs (dedupe_key)
  WHERE status IN ('queued', 'running');

CREATE INDEX jobs_queue_idx ON jobs (status, scheduled_at);
CREATE INDEX jobs_created_idx ON jobs (created_at DESC);

CREATE TABLE job_logs (
  id bigserial PRIMARY KEY,
  job_id uuid NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  ts timestamptz NOT NULL,
  level text NOT NULL CHECK (level IN ('debug', 'info', 'warn', 'error')),
  message text NOT NULL
);

CREATE INDEX job_logs_job_idx ON job_logs (job_id, id);

CREATE TABLE findings (
  id uuid PRIMARY KEY,
  fingerprint text NOT NULL UNIQUE,
  correlation_key text NOT NULL,
  tool text NOT NULL,
  rule_id text NOT NULL,
  title text NOT NULL,
  description text NOT NULL,
  cwe text[] NOT NULL DEFAULT '{}',
  cve text[] NOT NULL DEFAULT '{}',
  asset text NOT NULL,
  file text,
  line integer,
  endpoint text,
  severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
  confidence text NOT NULL CHECK (confidence IN ('high', 'medium', 'low', 'unknown')),
  evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  detected_at timestamptz NOT NULL,
  first_seen_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL,
  remediation text NOT NULL DEFAULT '',
  verification_status text NOT NULL CHECK (verification_status IN ('unverified', 'tool_verified', 'human_confirmed')),
  status text NOT NULL CHECK (status IN ('open', 'confirmed', 'false_positive', 'accepted_risk', 'resolved')),
  asvs text[] NOT NULL DEFAULT '{}',
  refs text[] NOT NULL DEFAULT '{}',
  scope_key text NOT NULL,
  profile_id text NOT NULL,
  first_job_id uuid NOT NULL REFERENCES jobs(id),
  last_job_id uuid NOT NULL REFERENCES jobs(id),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);

CREATE INDEX findings_status_idx ON findings (status);
CREATE INDEX findings_severity_idx ON findings (severity);
CREATE INDEX findings_tool_idx ON findings (tool);
CREATE INDEX findings_scope_idx ON findings (scope_key);
CREATE INDEX findings_last_seen_idx ON findings (last_seen_at DESC);
CREATE INDEX findings_cve_idx ON findings USING gin (cve);

CREATE TABLE finding_history (
  id bigserial PRIMARY KEY,
  finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  from_status text,
  to_status text NOT NULL,
  from_verification text,
  to_verification text NOT NULL,
  actor text NOT NULL,
  note text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL
);

CREATE INDEX finding_history_finding_idx ON finding_history (finding_id, id);

CREATE TABLE schedules (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  profile_id text NOT NULL,
  tool text NOT NULL,
  target text NOT NULL,
  target_kind text NOT NULL CHECK (target_kind IN ('path', 'git', 'file', 'image', 'url', 'none')),
  interval_seconds integer NOT NULL CHECK (interval_seconds BETWEEN 60 AND 2592000),
  enabled boolean NOT NULL DEFAULT true,
  next_run_at timestamptz NOT NULL,
  last_run_at timestamptz,
  last_job_id uuid REFERENCES jobs(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);

CREATE INDEX schedules_due_idx ON schedules (enabled, next_run_at);
