"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.ensureMfaTables = ensureMfaTables;
const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS admin_mfa_factor (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT 'totp',
  status TEXT NOT NULL DEFAULT 'pending',
  encrypted_secret TEXT NOT NULL,
  iv TEXT NOT NULL,
  auth_tag TEXT NOT NULL,
  last_used_step BIGINT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_mfa_factor_user_status
  ON admin_mfa_factor (user_id, status);

CREATE TABLE IF NOT EXISTS admin_mfa_recovery_code (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_mfa_recovery_user_unused
  ON admin_mfa_recovery_code (user_id)
  WHERE used_at IS NULL;

CREATE TABLE IF NOT EXISTS admin_mfa_challenge (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  session_token_hash TEXT NOT NULL,
  methods JSONB NOT NULL DEFAULT '["totp","recovery_code"]'::jsonb,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_mfa_challenge_lookup
  ON admin_mfa_challenge (user_id, session_token_hash, expires_at);

CREATE TABLE IF NOT EXISTS admin_mfa_session (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  session_token_hash TEXT NOT NULL,
  verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_mfa_session_user_token
  ON admin_mfa_session (user_id, session_token_hash);

CREATE TABLE IF NOT EXISTS admin_mfa_lockout (
  user_id TEXT PRIMARY KEY,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS admin_mfa_audit_log (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  actor_id TEXT,
  event TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_mfa_audit_created
  ON admin_mfa_audit_log (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_admin_mfa_audit_user
  ON admin_mfa_audit_log (user_id, created_at DESC);
`;
let tablesReady = false;
let initPromise = null;
/**
 * Concurrency-safe idempotent schema bootstrap using Medusa's PostgreSQL connection.
 */
async function ensureMfaTables(pg) {
    if (tablesReady)
        return;
    if (initPromise)
        return initPromise;
    initPromise = (async () => {
        await pg.raw(SCHEMA_SQL);
        tablesReady = true;
    })().finally(() => {
        initPromise = null;
    });
    return initPromise;
}
