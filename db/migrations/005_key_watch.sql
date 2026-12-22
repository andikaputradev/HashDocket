ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS audit_log_actor_kind_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_actor_kind_check
  CHECK (actor_kind IN ('staff', 'api_key', 'cli', 'system'));

CREATE TABLE IF NOT EXISTS expected_keys (
  issuer_id bytea NOT NULL REFERENCES issuers (issuer_id),
  signer text NOT NULL CHECK (signer ~ '^0x[0-9a-f]{40}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer_id, signer)
);

CREATE TABLE IF NOT EXISTS key_watch_cursor (
  registry text PRIMARY KEY CHECK (registry ~ '^eip155:[0-9]+:0x[0-9a-f]{40}$'),
  last_block bigint NOT NULL CHECK (last_block >= 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);
