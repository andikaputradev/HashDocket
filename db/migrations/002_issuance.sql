CREATE TABLE IF NOT EXISTS issuers (
  issuer_id bytea PRIMARY KEY CHECK (octet_length(issuer_id) = 32),
  did text NOT NULL UNIQUE,
  display_name text NOT NULL,
  signer_kind text NOT NULL CHECK (signer_kind IN ('aws-kms', 'local-dev')),
  signer_ref text NOT NULL,
  api_key_hash bytea NOT NULL UNIQUE CHECK (octet_length(api_key_hash) = 32),
  next_batch_seq bigint NOT NULL DEFAULT 1 CHECK (next_batch_seq >= 1),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS super_batches (
  id bigserial PRIMARY KEY,
  super_root bytea NOT NULL UNIQUE CHECK (octet_length(super_root) = 32),
  caip2 text NOT NULL,
  contract bytea NOT NULL CHECK (octet_length(contract) = 20),
  status text NOT NULL CHECK (status IN ('built', 'submitted', 'confirmed', 'failed')),
  tx_hash bytea CHECK (tx_hash IS NULL OR octet_length(tx_hash) = 32),
  onchain_batch_id bigint,
  block_number bigint,
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS issuer_batches (
  id bigserial PRIMARY KEY,
  issuer_id bytea NOT NULL REFERENCES issuers (issuer_id),
  batch_seq bigint NOT NULL,
  issued_at bigint NOT NULL,
  issuer_root bytea NOT NULL CHECK (octet_length(issuer_root) = 32),
  leaf_count integer NOT NULL CHECK (leaf_count >= 1),
  signer bytea NOT NULL CHECK (octet_length(signer) = 20),
  signature bytea NOT NULL CHECK (octet_length(signature) = 65),
  super_batch_id bigint REFERENCES super_batches (id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (issuer_id, batch_seq)
);

CREATE TABLE IF NOT EXISTS documents (
  doc_id bytea PRIMARY KEY CHECK (octet_length(doc_id) = 16),
  issuer_id bytea NOT NULL REFERENCES issuers (issuer_id),
  status text NOT NULL CHECK (status IN ('reserved', 'pending', 'batched', 'anchored', 'revoked')),
  doc_hash bytea CHECK (doc_hash IS NULL OR octet_length(doc_hash) = 32),
  salt bytea CHECK (salt IS NULL OR octet_length(salt) = 32),
  meta jsonb,
  leaf bytea CHECK (leaf IS NULL OR octet_length(leaf) = 32),
  issuer_batch_id bigint REFERENCES issuer_batches (id),
  revocation_tx bytea,
  reserved_at timestamptz NOT NULL DEFAULT now(),
  finalized_at timestamptz,
  CHECK (status = 'reserved' OR (doc_hash IS NOT NULL AND salt IS NOT NULL AND meta IS NOT NULL AND leaf IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS documents_issuer_hash_idx ON documents (issuer_id, doc_hash) WHERE doc_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS documents_pending_idx ON documents (issuer_id, finalized_at) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS issuer_batches_unanchored_idx ON issuer_batches (id) WHERE super_batch_id IS NULL;
