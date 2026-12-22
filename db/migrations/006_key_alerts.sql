CREATE TABLE IF NOT EXISTS key_alerts (
  issuer_id bytea NOT NULL REFERENCES issuers (issuer_id),
  signer text NOT NULL CHECK (signer ~ '^0x[0-9a-f]{40}$'),
  valid_from bigint NOT NULL CHECK (valid_from > 0),
  tx_hash text NOT NULL CHECK (tx_hash ~ '^0x[0-9a-f]{64}$'),
  block_number bigint NOT NULL CHECK (block_number >= 0),
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'rejected', 'dismissed')),
  created_at timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  resolved_by uuid REFERENCES staff (id),
  resolution_tx text CHECK (resolution_tx IS NULL OR resolution_tx ~ '^0x[0-9a-f]{64}$'),
  PRIMARY KEY (issuer_id, signer),
  CHECK ((status = 'open') = (resolved_at IS NULL))
);

CREATE INDEX IF NOT EXISTS key_alerts_open_idx ON key_alerts (issuer_id) WHERE status = 'open';
