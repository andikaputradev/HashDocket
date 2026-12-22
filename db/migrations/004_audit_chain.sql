ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS seq bigint;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS prev_hash bytea;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS row_hash bytea;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS payload text;

CREATE UNIQUE INDEX IF NOT EXISTS audit_log_chain_idx ON audit_log (issuer_id, seq) WHERE seq IS NOT NULL;

CREATE OR REPLACE FUNCTION audit_log_chain_check() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  last_seq bigint;
  last_hash bytea;
  doc jsonb;
  doc_hex text;
BEGIN
  IF NEW.seq IS NULL OR NEW.prev_hash IS NULL OR NEW.row_hash IS NULL OR NEW.payload IS NULL THEN
    RAISE EXCEPTION 'audit_log rows must be hash-chained';
  END IF;
  SELECT seq, row_hash INTO last_seq, last_hash FROM audit_log
    WHERE issuer_id = NEW.issuer_id AND seq IS NOT NULL
    ORDER BY seq DESC LIMIT 1;
  IF NEW.seq <> coalesce(last_seq, 0) + 1 THEN
    RAISE EXCEPTION 'audit_log seq % does not follow %', NEW.seq, coalesce(last_seq, 0);
  END IF;
  IF NEW.prev_hash <> coalesce(last_hash, decode(repeat('00', 32), 'hex')) THEN
    RAISE EXCEPTION 'audit_log prev_hash does not link to the previous row';
  END IF;
  IF NEW.row_hash <> sha256(NEW.prev_hash || convert_to(NEW.payload, 'UTF8')) THEN
    RAISE EXCEPTION 'audit_log row_hash does not match the payload';
  END IF;
  doc := NEW.payload::jsonb;
  doc_hex := NULL;
  IF NEW.doc_id IS NOT NULL THEN
    doc_hex := '0x' || encode(NEW.doc_id, 'hex');
  END IF;
  IF (doc ->> 'seq')::bigint IS DISTINCT FROM NEW.seq
     OR doc ->> 'issuerId' IS DISTINCT FROM '0x' || encode(NEW.issuer_id, 'hex')
     OR doc ->> 'actorKind' IS DISTINCT FROM NEW.actor_kind
     OR doc ->> 'action' IS DISTINCT FROM NEW.action
     OR doc ->> 'staffId' IS DISTINCT FROM NEW.staff_id::text
     OR doc ->> 'docId' IS DISTINCT FROM doc_hex
     OR (doc -> 'details') IS DISTINCT FROM NEW.details THEN
    RAISE EXCEPTION 'audit_log payload does not match its columns';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS audit_log_chain ON audit_log;
CREATE TRIGGER audit_log_chain BEFORE INSERT ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_chain_check();

CREATE TABLE IF NOT EXISTS audit_checkpoints (
  id bigserial PRIMARY KEY,
  issuer_id bytea NOT NULL REFERENCES issuers (issuer_id),
  seq bigint NOT NULL CHECK (seq >= 1),
  head_hash bytea NOT NULL CHECK (octet_length(head_hash) = 32),
  leaf bytea NOT NULL UNIQUE CHECK (octet_length(leaf) = 32),
  super_batch_id bigint REFERENCES super_batches (id),
  proof jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (issuer_id, seq)
);

CREATE INDEX IF NOT EXISTS audit_checkpoints_pending_idx ON audit_checkpoints (id) WHERE super_batch_id IS NULL;
