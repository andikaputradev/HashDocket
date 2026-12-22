CREATE TABLE IF NOT EXISTS monitor_cursor (
  name text PRIMARY KEY CHECK (char_length(name) BETWEEN 1 AND 200),
  last_block bigint NOT NULL CHECK (last_block >= 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS monitor_state (
  key text PRIMARY KEY CHECK (char_length(key) BETWEEN 1 AND 200),
  value text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS monitor_events (
  id bigserial PRIMARY KEY,
  chain text NOT NULL,
  contract text CHECK (contract IS NULL OR contract ~ '^0x[0-9a-f]{40}$'),
  contract_name text NOT NULL,
  block_number bigint CHECK (block_number IS NULL OR block_number >= 0),
  log_index integer CHECK (log_index IS NULL OR log_index >= 0),
  tx_hash text CHECK (tx_hash IS NULL OR tx_hash ~ '^0x[0-9a-f]{64}$'),
  event text NOT NULL CHECK (char_length(event) BETWEEN 1 AND 100),
  severity text NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  summary text NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 1000),
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  delivery text NOT NULL DEFAULT 'pending' CHECK (delivery IN ('pending', 'sent', 'skipped', 'failed')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz
);

CREATE UNIQUE INDEX IF NOT EXISTS monitor_events_log_idx
  ON monitor_events (chain, tx_hash, log_index) WHERE tx_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS monitor_events_pending_idx
  ON monitor_events (next_attempt_at) WHERE delivery = 'pending';
