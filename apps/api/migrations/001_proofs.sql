CREATE TABLE IF NOT EXISTS proofs (
  doc_id bytea PRIMARY KEY CHECK (octet_length(doc_id) = 16),
  doc_hash bytea NOT NULL CHECK (octet_length(doc_hash) = 32),
  issuer_id bytea NOT NULL CHECK (octet_length(issuer_id) = 32),
  proof jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS proofs_doc_hash_idx ON proofs (doc_hash);
CREATE INDEX IF NOT EXISTS proofs_issuer_idx ON proofs (issuer_id);
