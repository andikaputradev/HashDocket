CREATE TABLE IF NOT EXISTS staff (
  id uuid PRIMARY KEY,
  issuer_id bytea NOT NULL REFERENCES issuers (issuer_id),
  display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
  role text NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  active boolean NOT NULL DEFAULT true,
  created_by uuid REFERENCES staff (id),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS staff_issuer_idx ON staff (issuer_id, created_at);

CREATE TABLE IF NOT EXISTS staff_invites (
  token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  staff_id uuid NOT NULL REFERENCES staff (id),
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  credential_id text PRIMARY KEY CHECK (
    credential_id ~ '^[A-Za-z0-9_-]+$' AND char_length(credential_id) BETWEEN 16 AND 1366
  ),
  staff_id uuid NOT NULL REFERENCES staff (id),
  public_key bytea NOT NULL,
  counter bigint NOT NULL DEFAULT 0 CHECK (counter >= 0),
  transports text[] NOT NULL DEFAULT '{}',
  device_type text NOT NULL CHECK (device_type IN ('singleDevice', 'multiDevice')),
  backed_up boolean NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);

CREATE INDEX IF NOT EXISTS webauthn_credentials_staff_idx ON webauthn_credentials (staff_id);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id uuid PRIMARY KEY,
  challenge text NOT NULL,
  purpose text NOT NULL CHECK (purpose IN ('register', 'login')),
  staff_id uuid REFERENCES staff (id),
  expires_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS staff_sessions (
  token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  staff_id uuid NOT NULL REFERENCES staff (id),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS staff_sessions_staff_idx ON staff_sessions (staff_id);

CREATE TABLE IF NOT EXISTS audit_log (
  id bigserial PRIMARY KEY,
  issuer_id bytea NOT NULL REFERENCES issuers (issuer_id),
  actor_kind text NOT NULL CHECK (actor_kind IN ('staff', 'api_key', 'cli')),
  staff_id uuid REFERENCES staff (id),
  action text NOT NULL CHECK (action ~ '^[a-z]+\.[a-z_]+$'),
  doc_id bytea CHECK (doc_id IS NULL OR octet_length(doc_id) = 16),
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  at timestamptz NOT NULL DEFAULT now(),
  CHECK (actor_kind <> 'staff' OR staff_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS audit_log_issuer_idx ON audit_log (issuer_id, id DESC);

CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END;
$$;

DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();
