# @hectasquare/medusa-plugin-admin-mfa

Mandatory **Admin MFA (2FA)** plugin for **Medusa v2.12+** (no Medusa core upgrade required), engineered for **Amazon Selling Partner API (SP-API) Data Protection Policy (DPP)** compliance and mirroring **Medusa 2.16's native `/auth/mfa/*` API contract**.

[![GitHub Repository](https://img.shields.io/badge/GitHub-Repository-181717.svg?logo=github)](https://github.com/HectaSquareUK/medusa-plugin-admin-mfa)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Medusa v2.12+](https://img.shields.io/badge/Medusa-v2.12%2B-green.svg)](https://medusajs.com)
[![RFC 6238 TOTP](https://img.shields.io/badge/MFA-RFC_6238_TOTP-blue.svg)](https://datatracker.ietf.org/doc/html/rfc6238)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.x-blue.svg)](https://www.typescriptlang.org/)

---

## Table of Contents

1. [Why TOTP Instead of Email / SMS OTP?](#1-why-totp-instead-of-email--sms-otp)
2. [How It Works (Architecture & Flow)](#2-how-it-works-architecture--flow)
3. [Key Features](#3-key-features)
4. [Installation](#4-installation)
5. [Environment Variables & Railway Setup](#5-environment-variables--railway-setup)
6. [Configuration Reference (`medusa-config.js`)](#6-configuration-reference-medusa-configjs)
7. [REST API Reference (Medusa 2.16 Compatible)](#7-rest-api-reference-medusa-216-compatible)
8. [Database Schema](#8-database-schema)
9. [Admin UI & Global Guard Widget](#9-admin-ui--global-guard-widget)
10. [Amazon SP-API DPP Compliance Mapping](#10-amazon-sp-api-dpp-compliance-mapping)
11. [End-to-End Testing Checklist](#11-end-to-end-testing-checklist)
12. [Emergency Break-Glass Reset Runbook](#12-emergency-break-glass-reset-runbook)
13. [Future Migration to Native Medusa 2.16+ / 2.24+ MFA](#13-future-migration-to-native-medusa-216--224-mfa)
14. [Development & Testing](#14-development--testing)

---

## 1. Why TOTP Instead of Email / SMS OTP?

Amazon's **SP-API Data Protection Policy (DPP)** aligns with NIST MFA guidelines requiring *"something you know + something you have"*.

- **Approved & enforced by this plugin:** **RFC 6238 TOTP authenticator apps** (Google Authenticator, Authy, 1Password, Microsoft Authenticator) + **10 single-use scrypt-hashed recovery codes**.
- **Intentionally NOT used as a factor:** Email OTP and SMS OTP. Email accounts are frequently protected only by a password and do not provide strong out-of-band factor separation during SP-API security audits.

---

## 2. How It Works (Architecture & Flow)

This plugin enforces **two-layer mandatory MFA** without patching Medusa core:

```mermaid
flowchart TD
    A["Admin logs in via Basic Login (/auth/user/emailpass)"] --> B["Admin accesses any /admin/* API or dashboard page"]
    B --> C{"Server Middleware checks DB MFA state"}
    C -->|"No enabled TOTP factor"| D["403 MFA_ENROLLMENT_REQUIRED"]
    C -->|"TOTP enabled, session not verified"| E["403 MFA_REQUIRED (+ authmfachal_...)"]
    C -->|"TOTP enabled & verified session active"| F["Allow /admin/* request"]
    D --> G["MfaGuardWidget redirects to /app/security-mfa (QR Enrollment)"]
    E --> H["MfaGuardWidget redirects to /app/security-mfa (6-Digit Verify / Recovery)"]
    G --> I["Save 10 one-time recovery codes"]
    I --> F
    H --> F
```

- **Fail-closed server enforcement:** Even if a user bypasses the browser UI or calls `/admin/*` directly via `curl`/Postman with a valid login cookie or Bearer JWT, the backend middleware blocks every endpoint except the exact minimal allowlist:
  - `/admin/users/me`
  - `/admin/feature-flags`
  - `/admin/mfa/status`
  - `/auth/mfa/*`
  - `/auth/session`

---

## 3. Key Features

- **Zero Medusa Core Upgrade:** Compatible with `@medusajs/* ^2.12.0` (and React `18.2+` / `19+`).
- **Basic Login Compatible:** Works seamlessly with Medusa Admin's built-in email/password login.
- **AES-256-GCM Secret Encryption:** TOTP secrets are encrypted at rest with a random 12-byte IV and 16-byte authentication tag per record.
- **RFC 6238 TOTP (`node:crypto`):** Pure Node built-in implementation (HMAC-SHA1, 6 digits, 30s period, ±1 step clock-skew tolerance) with zero third-party auth library risk.
- **Single-Use Replay Protection:** Stores `last_used_step` so the same 6-digit code cannot be replayed within the same 30-second window.
- **Identity-Scoped Lockout:** Failed attempts are tracked per `user_id` (not per login challenge). Starting a new login does **not** reset the counter. Locks out for 15 minutes after **5 failed attempts** (stricter than Amazon DPP's ≤10 threshold).
- **Scrypt-Hashed Single-Use Recovery Codes:** 10 backup codes (`XXXX-XXXX-XX`, excluding ambiguous `0/O/1/I/L`), shown once, salted and hashed with `crypto.scryptSync`.
- **Session-Bound Verification:** Challenges (`authmfachal_...`) and verified sessions are hashed and bound strictly to the active session cookie or Bearer JWT.
- **Immutable Audit Trail:** Every enroll, verify, failure, lockout, recovery use, regeneration, disable, and admin reset event is recorded in PostgreSQL (`admin_mfa_audit_log`).
- **Medusa 2.16-Compatible Contract:** Mirrors native `/auth/mfa/*` paths and option names for a painless future upgrade.

---

## 4. Installation

### Option A — From GitHub (Testing / `AMAZON` branch)

Prebuilt `.medusa/server` output is committed on the `AMAZON` branch so Railway and CI environments install cleanly without needing `devDependencies` or local TypeScript path aliases:

```bash
pnpm add github:HectaSquareUK/medusa-plugin-admin-mfa#AMAZON
# or
npm install github:HectaSquareUK/medusa-plugin-admin-mfa#AMAZON
```

> **Note for Railway / CI with `--frozen-lockfile`:** Always commit the updated `pnpm-lock.yaml` (or `package-lock.json`) after installing so CI builds pass.

### Option B — From npm Registry (Once Published)

```bash
pnpm add @hectasquare/medusa-plugin-admin-mfa
# or
npm install @hectasquare/medusa-plugin-admin-mfa
```

---

## 5. Environment Variables & Railway Setup

Generate a cryptographically strong 64-character hex key:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Add **only** this variable to **Railway → Variables** (and to local `.env` if developing locally):

```env
AUTH_MFA_ENCRYPTION_KEY=your_64_character_hex_secret_here
```

> **CRITICAL — Back Up This Key:** Store `AUTH_MFA_ENCRYPTION_KEY` in your password manager / secrets vault. Losing it renders every enrolled TOTP secret undecryptable and requires all admins to re-enroll.

Optional environment variable fallbacks (if not specified in `medusa-config.js`):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AUTH_MFA_ENCRYPTION_KEY` | *(required)* | Minimum 32 chars (64-char hex recommended). |
| `AUTH_MFA_ISSUER` | `HectaStation` | App label displayed in authenticator apps. |
| `AUTH_MFA_MANDATORY` | `true` | Set `false` only for temporary soft rollout. |

---

## 6. Configuration Reference (`medusa-config.js`)

```js
plugins: [
  {
    resolve: "@hectasquare/medusa-plugin-admin-mfa",
    options: {
      encryption_key: process.env.AUTH_MFA_ENCRYPTION_KEY,
      issuer: "HectaStation",
      mandatory: true,
      challenge_ttl_seconds: 300,   // 5 minutes before a pending challenge expires
      session_ttl_seconds: 28800,   // 8 hours before re-verifying TOTP
      max_attempts: 5,              // Identity-scoped lockout threshold (DPP requires <= 10)
      lockout_seconds: 900,         // 15 minute lockout duration
      recovery_code_count: 10,      // Number of single-use backup codes generated
      disable_policy: "challenge",  // "challenge" requires live TOTP; blocked when mandatory: true
      exempt_api_keys: true,        // Do not block machine/integration API keys
      digits: 6,                    // TOTP digits
      period: 30,                   // TOTP period in seconds
    },
  },
]
```

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `encryption_key` | `string` | `process.env.AUTH_MFA_ENCRYPTION_KEY` | **Required.** Key used to derive the AES-256-GCM key via SHA-256. |
| `issuer` | `string` | `"HectaStation"` | Label shown in Google Authenticator / Authy / 1Password. |
| `mandatory` | `boolean` | `true` | Forces every admin user to enroll and verify before accessing `/admin/*`. |
| `challenge_ttl_seconds` | `number` | `300` | Lifetime of an `authmfachal_...` challenge in seconds. |
| `session_ttl_seconds` | `number` | `28800` | How long a verified MFA session stays valid before prompting again. |
| `max_attempts` | `number` | `5` | Consecutive failed attempts before locking the account. |
| `lockout_seconds` | `number` | `900` | Lockout duration in seconds. |
| `recovery_code_count` | `number` | `10` | Backup recovery codes generated on enrollment/regeneration. |
| `disable_policy` | `"session" \| "challenge"` | `"challenge"` | Policy for deleting factors (only applies if `mandatory: false`). |
| `exempt_api_keys` | `boolean` | `true` | Exempts non-`user` actors (e.g. secret API keys) from interactive MFA. |
| `digits` | `number` | `6` | RFC 6238 code length. |
| `period` | `number` | `30` | RFC 6238 time step in seconds. |

---

## 7. REST API Reference (Medusa 2.16 Compatible)

All endpoints require an authenticated admin session cookie or Bearer JWT (`actor_type === "user"`).

### Auth MFA Endpoints (`/auth/mfa/*`)

| Method | Endpoint | Description |
| :---: | :--- | :--- |
| `GET` | `/auth/mfa/factors` | List enrolled factors (`id`, `provider`, `status`, timestamps). Secrets are never returned. |
| `POST` | `/auth/mfa/factors` | Start TOTP enrollment (`{ "provider": "totp" }`). Returns `{ factor, secret, otpauth_url, issuer }`. |
| `POST` | `/auth/mfa/factors/:id/verify` | Verify first 6-digit code (`{ "code": "123456" }`). Enables factor, verifies session, returns **10 one-time `recovery_codes`**. |
| `DELETE` | `/auth/mfa/factors/:id` | Disable a factor (returns `403 MFA_MANDATORY` when `mandatory: true`). |
| `POST` | `/auth/mfa/challenges/:id/verify` | Complete session challenge with `{ "method": "totp" \| "recovery_code", "code": "..." }`. |
| `POST` | `/auth/mfa/recovery-codes` | Regenerate recovery codes (requires current live TOTP `{ "code": "123456" }`). Invalidates previous unused codes. |

### Admin Management & Compliance Endpoints (`/admin/mfa/*`)

| Method | Endpoint | MFA Gate | Description |
| :---: | :--- | :---: | :--- |
| `GET` | `/admin/mfa/status` | Allowlisted | Returns `{ mandatory, enrolled, verified, expires_at, locked_until, failed_attempts, max_attempts, remaining_recovery_codes, active_challenge, issuer, email }`. |
| `GET` | `/admin/mfa/audit?limit=50&offset=0` | Verified MFA | Returns paginated immutable entries from `admin_mfa_audit_log`. |
| `POST` | `/admin/mfa/reset/:userId` | Verified MFA + live TOTP | Resets another admin's MFA (`{ "code": "123456", "reason": "..." }`) and records `mfa.admin_reset`. |

### Error Codes

| HTTP | Code | Meaning |
| :---: | :--- | :--- |
| `403` | `MFA_ENROLLMENT_REQUIRED` | Admin has no enabled TOTP factor and `mandatory: true`. |
| `403` | `MFA_REQUIRED` | Admin has TOTP enabled, but the current session is not yet verified (`mfa_challenge` included). |
| `403` | `MFA_MANDATORY` | Attempted to disable MFA while `mandatory: true`. |
| `401` | `INVALID_MFA_CODE` | Incorrect 6-digit TOTP code. |
| `401` | `MFA_CODE_REPLAYED` | Valid code already used in the current 30-second window. |
| `401` | `INVALID_RECOVERY_CODE` | Recovery code is invalid or already consumed. |
| `401` | `MFA_CHALLENGE_EXPIRED` | Challenge exceeded `challenge_ttl_seconds`. |
| `429` | `MFA_LOCKED_OUT` | Account locked after `max_attempts` failures (`retry_after_seconds` included). |

---

## 8. Database Schema

Tables are created **idempotently** at runtime via `ensureMfaTables(pg)` (concurrency-safe singleton promise). If your production DB role lacks DDL permissions, apply [sql/schema.sql](./sql/schema.sql) manually during deployment.

| Table | Purpose |
| :--- | :--- |
| `admin_mfa_factor` | Encrypted TOTP secrets (`encrypted_secret`, `iv`, `auth_tag`), status (`pending`/`enabled`), and `last_used_step` replay guard. |
| `admin_mfa_recovery_code` | Salted `scrypt` hashes of single-use backup recovery codes (`used_at` tracks consumption). |
| `admin_mfa_challenge` | Short-lived session-bound challenges (`authmfachal_...`). |
| `admin_mfa_session` | Active MFA-verified session markers with `expires_at`. |
| `admin_mfa_lockout` | Identity-scoped failed attempt counters and `locked_until` timestamps. |
| `admin_mfa_audit_log` | Immutable compliance trail (`user_id`, `actor_id`, `event`, `ip`, `user_agent`, `metadata`, `created_at`). |

---

## 9. Admin UI & Global Guard Widget

- **Route:** `/app/security-mfa` (**Security & 2FA** in Admin sidebar)
  - **Enrollment:** QR code rendered client-side via `qrcode.toDataURL` + copyable manual Base32 secret + 6-digit confirmation.
  - **One-time recovery codes:** Displayed once with **Copy All**, **Download `.txt`**, and mandatory acknowledgement checkbox.
  - **Challenge verification:** Clean 6-digit TOTP input + **"Use a recovery code"** toggle + lockout countdown + **Sign Out** button.
  - **Management:** Active session expiry, remaining recovery codes count, **Regenerate Recovery Codes** (gated by live TOTP), and **MFA Audit Log** table.
- **Guard Widget:** `MfaGuardWidget` (injected into order, product, customer, and profile views)
  - Checks `/admin/mfa/status` on mount and redirects un-enrolled or unverified admins straight to `/app/security-mfa`.
  - Installs an idempotent `window.fetch` response interceptor (cloning responses safely) that redirects to `/app/security-mfa` on any `403 MFA_REQUIRED` / `MFA_ENROLLMENT_REQUIRED`.

---

## 10. Amazon SP-API DPP Compliance Mapping

| Amazon SP-API DPP Control | Implementation in This Plugin |
| :--- | :--- |
| Mandatory MFA for accounts accessing restricted data | `mandatory: true` fail-closed `/admin/*` middleware |
| Strong second factor (NIST-aligned) | RFC 6238 TOTP authenticator apps (no email/SMS OTP) |
| Encryption of authentication secrets at rest | AES-256-GCM with per-record 12-byte random IV & auth tag |
| Brute-force & account lockout (≤ 10 failed attempts) | Identity-scoped lockout at **5 failed attempts** (15-min cooldown) |
| Replay resistance | `last_used_step` rejects duplicate TOTP codes in the same 30s window |
| Audit logging of auth/MFA events | `admin_mfa_audit_log` (`mfa.enrolled`, `mfa.verified`, `mfa.verify_failed`, `mfa.locked_out`, `mfa.recovery_code_used`, `mfa.recovery_codes_regenerated`, `mfa.admin_reset`) |
| Minimal dependency supply-chain footprint | Uses Node built-in `crypto`; only `qrcode` and `zod` runtime deps |

---

## 11. End-to-End Testing Checklist

1. **Mandatory Enrollment:** Log into `/app/login` → redirected to `/app/security-mfa` → scan QR with Google Authenticator / Authy / 1Password → verify 6-digit code → download 10 recovery codes → tick checkbox → **Continue to Dashboard**.
2. **Backend Enforcement (No Bypass):** In an **Incognito** window, log in with email/password and visit `/admin/orders` directly **before** completing 2FA → confirm `403` JSON with `code: "MFA_REQUIRED"`.
3. **Normal 2FA Login:** Sign out and back in → redirected to `/app/security-mfa` → enter fresh 6-digit code → granted access.
4. **Recovery Code (Single-Use):** Click **Use a recovery code** → sign in once → sign out and try the same code again → rejected.
5. **Replay Protection & Audit Log:** Reuse the same 6-digit code inside 30s → rejected (`MFA_CODE_REPLAYED`). Confirm events appear in the **MFA Audit Log** table with timestamps and IPs.
6. **Lockout (Test Admin):** Enter 5 wrong codes → account locks for 15 minutes even after signing out and logging back in.

---

## 12. Emergency Break-Glass Reset Runbook

If an admin loses **both** their authenticator device and all 10 recovery codes:

### Preferred — Reset via Another MFA-Verified Admin

Call `POST /admin/mfa/reset/:targetUserId` using a verified admin session:

```json
{
  "code": "123456",
  "reason": "Verified identity via video call; lost phone and recovery codes"
}
```

Records `mfa.admin_reset` with both `actor_id` and `user_id` in `admin_mfa_audit_log`.

### Last Resort — Solo Admin DBA Reset

After verifying ownership out-of-band, run on PostgreSQL:

```sql
DELETE FROM admin_mfa_factor WHERE user_id = '<USER_ID>';
DELETE FROM admin_mfa_recovery_code WHERE user_id = '<USER_ID>';
DELETE FROM admin_mfa_session WHERE user_id = '<USER_ID>';
DELETE FROM admin_mfa_challenge WHERE user_id = '<USER_ID>';
DELETE FROM admin_mfa_lockout WHERE user_id = '<USER_ID>';
INSERT INTO admin_mfa_audit_log (id, user_id, actor_id, event, metadata)
VALUES (
  'mfaaudit_breakglass_' || extract(epoch from now())::text,
  '<USER_ID>',
  'break_glass_dba',
  'mfa.break_glass_reset',
  '{"reason":"manual DBA recovery"}'::jsonb
);
```

On next login, the admin will immediately be forced to re-enroll a new TOTP authenticator app.

---

## 13. Future Migration to Native Medusa 2.16+ / 2.24+ MFA

When you eventually upgrade Medusa core to **v2.16+ / v2.24+**:
1. Keep the same `AUTH_MFA_ENCRYPTION_KEY` env var.
2. Move your config block into `@medusajs/medusa/auth` options (`mfa: { encryption_key, challenge_ttl_seconds, max_attempts, recovery_code_count, disable_policy: "challenge", providers: [{ id: "totp", options: { issuer: "HectaStation", digits: 6, period: 30 } }] }`).
3. Replace custom `/admin/*` middleware with Medusa's native `authenticate("user", ["session", "bearer", "api-key"], { requireMfa: { maxAgeSeconds: 300 } })`.
4. Remove `@hectasquare/medusa-plugin-admin-mfa` from `package.json` and `medusa-config.js`.

---

## 14. Development & Testing

```bash
npm install --legacy-peer-deps
npm run build     # Compiles TypeScript into .medusa/server
npm test          # Runs node:test unit tests (AES-256-GCM, Base32, RFC 6238 TOTP, replay guard, scrypt recovery codes)
```

---

## License

Apache-2.0 — © HectaSquare Team
