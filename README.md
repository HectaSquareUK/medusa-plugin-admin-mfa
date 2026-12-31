# @hectasquare/medusa-plugin-admin-mfa

Mandatory **Admin MFA (2FA)** plugin for **Medusa v2.12+** (no core upgrade required), designed for **Amazon SP-API Data Protection Policy (DPP)** compliance and mirroring **Medusa 2.16's native `/auth/mfa/*` API contract**.

## Why TOTP Instead of Email OTP?
Amazon SP-API DPP aligns with NIST MFA guidelines requiring *"something you know + something you have"*. This plugin enforces **RFC 6238 TOTP authenticator apps** (Google Authenticator, Authy, 1Password, Microsoft Authenticator) plus **10 single-use scrypt-hashed recovery codes**. Email OTP is intentionally not used as an MFA factor.

---

## Key Features
- **Zero Medusa Core Upgrade:** Works on `@medusajs/* ^2.12.0` with basic email/password login.
- **Mandatory Two-Layer Enforcement:**
  - **Server-side (fail-closed):** Middleware blocks all `/admin/*` requests (except `/admin/users/me`, `/admin/feature-flags`, `/admin/mfa/status`, `/auth/mfa/*`, `/auth/session`) with `403 MFA_ENROLLMENT_REQUIRED` or `403 MFA_REQUIRED`.
  - **Admin UI:** Global guard widget redirects un-enrolled or unverified admins straight to `/app/security-mfa`.
- **Medusa 2.16-Compatible API Contract:** Exposes `/auth/mfa/factors`, `/auth/mfa/factors/:id/verify`, `/auth/mfa/factors/:id`, `/auth/mfa/challenges/:id/verify`, and `/auth/mfa/recovery-codes`.
- **Amazon SP-API DPP & Medusa 2.24 Hardening:**
  - **AES-256-GCM** encrypted TOTP secrets at rest (`AUTH_MFA_ENCRYPTION_KEY`).
  - **Identity-scoped lockout** after **5 failed attempts** (stricter than DPP's ≤10 threshold) with a 15-minute cooldown; re-logging in does not reset the counter.
  - **Single-use TOTP replay protection** (`last_used_step`).
  - **Session-bound challenges & DB-backed session verification.**
  - **Live TOTP confirmation** required before regenerating recovery codes or performing emergency resets.
  - **Immutable PostgreSQL audit trail** (`admin_mfa_audit_log`).

---

## Installation

```bash
npm install @hectasquare/medusa-plugin-admin-mfa
```

## Environment Variable Setup

Generate a strong 64-character hex encryption key and store it in your secrets manager and `.env`:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

```env
AUTH_MFA_ENCRYPTION_KEY=your_64_character_hex_secret_here
```

> **CRITICAL:** Back up `AUTH_MFA_ENCRYPTION_KEY` securely. Losing this key makes all enrolled TOTP secrets unreadable and requires every admin to re-enroll.

---

## Configuration (`medusa-config.ts`)

```ts
module.exports = defineConfig({
  plugins: [
    {
      resolve: "@hectasquare/medusa-plugin-admin-mfa",
      options: {
        encryption_key: process.env.AUTH_MFA_ENCRYPTION_KEY,
        issuer: "HectaStation",
        mandatory: true,
        challenge_ttl_seconds: 300,   // 5 minutes
        session_ttl_seconds: 28800,   // 8 hours
        max_attempts: 5,              // Stricter than Amazon DPP <= 10 limit
        lockout_seconds: 900,         // 15 minutes
        recovery_code_count: 10,
        disable_policy: "challenge",  // Cannot disable without live TOTP
        exempt_api_keys: true,        // Do not break machine API keys
      },
    },
  ],
})
```

Database tables are created **idempotently** at runtime. If your production database user does not have DDL privileges, run `sql/schema.sql` during deployment.

---

## Amazon SP-API DPP Compliance Mapping

| SP-API DPP Requirement | How This Plugin Satisfies It |
| :--- | :--- |
| Mandatory MFA for accounts accessing restricted data | `mandatory: true` fail-closed `/admin/*` middleware |
| Strong second factor (NIST aligned) | RFC 6238 TOTP authenticator app (no email/SMS OTP) |
| Encryption of sensitive authentication secrets at rest | AES-256-GCM with per-record 12-byte random IV & auth tag |
| Account lockout (≤ 10 failed attempts) | Identity-scoped lockout at **5 failed attempts** (15 min cooldown) |
| Audit logging of authentication events | `admin_mfa_audit_log` records enroll, verify, fail, lockout, recovery use, regen, and reset |

---

## Emergency Break-Glass Reset Runbook

If an admin loses both their authenticator device **and** all 10 recovery codes:

1. **Preferred (Another MFA-Verified Admin):**
   Call `POST /admin/mfa/reset/:targetUserId` using a verified admin session with:
   ```json
   {
     "code": "123456",
     "reason": "Verified identity via video call; lost phone and recovery codes"
   }
   ```
   The action is recorded in `admin_mfa_audit_log` with `actor_id`, `user_id`, IP, and reason.

2. **Last-Resort (Solo Admin Lost Device — DB Access):**
   After verifying ownership out-of-band, run on PostgreSQL:
   ```sql
   DELETE FROM admin_mfa_factor WHERE user_id = '<USER_ID>';
   DELETE FROM admin_mfa_recovery_code WHERE user_id = '<USER_ID>';
   DELETE FROM admin_mfa_session WHERE user_id = '<USER_ID>';
   DELETE FROM admin_mfa_challenge WHERE user_id = '<USER_ID>';
   DELETE FROM admin_mfa_lockout WHERE user_id = '<USER_ID>';
   INSERT INTO admin_mfa_audit_log (id, user_id, actor_id, event, metadata)
   VALUES ('mfaaudit_breakglass_' || extract(epoch from now())::text, '<USER_ID>', 'break_glass_dba', 'mfa.break_glass_reset', '{"reason":"manual DBA recovery"}'::jsonb);
   ```
   On next login, the admin will be immediately forced to re-enroll a new TOTP authenticator app.

---

## License
Apache-2.0
