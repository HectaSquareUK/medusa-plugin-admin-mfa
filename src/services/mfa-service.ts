import { AdminMfaOptions, RequestMeta } from "../utils/config"
import { decryptSecret, encryptSecret, randomId } from "../utils/crypto"
import {
  generateRecoveryCodes,
  hashRecoveryCode,
  verifyRecoveryCode,
} from "../utils/recovery-codes"
import {
  buildOtpAuthUrl,
  generateTotpSecret,
  verifyTotpCode,
} from "../utils/totp"
import { ensureMfaTables } from "./mfa-store"

export class MfaError extends Error {
  status: number
  code: string
  extra?: Record<string, any>

  constructor(
    status: number,
    code: string,
    message: string,
    extra?: Record<string, any>
  ) {
    super(message)
    this.name = "MfaError"
    this.status = status
    this.code = code
    this.extra = extra
  }
}

export interface PublicMfaFactor {
  id: string
  provider: string
  status: string
  created_at: string
  updated_at: string
}

export interface MfaChallengeDTO {
  id: string
  methods: string[]
  expires_at: string
}

export interface MfaStatusDTO {
  mandatory: boolean
  enrolled: boolean
  verified: boolean
  expires_at: string | null
  locked_until: string | null
  failed_attempts: number
  max_attempts: number
  remaining_recovery_codes: number
  active_challenge: MfaChallengeDTO | null
  issuer: string
  email: string | null
}

export class AdminMfaService {
  private pg: any

  constructor(pg: any) {
    this.pg = pg
  }

  private async ready(): Promise<void> {
    await ensureMfaTables(this.pg)
  }

  async logAudit(params: {
    user_id: string
    actor_id?: string | null
    event: string
    reqMeta?: RequestMeta
    metadata?: Record<string, any>
  }): Promise<void> {
    await this.ready()
    await this.pg.raw(
      `
        INSERT INTO admin_mfa_audit_log (id, user_id, actor_id, event, ip, user_agent, metadata)
        VALUES (?, ?, ?, ?, ?, ?, ?::jsonb)
      `,
      [
        randomId("mfaaudit"),
        params.user_id,
        params.actor_id ?? params.user_id,
        params.event,
        params.reqMeta?.ip ?? null,
        params.reqMeta?.user_agent ?? null,
        JSON.stringify(params.metadata || {}),
      ]
    )
  }

  async listFactors(userId: string): Promise<PublicMfaFactor[]> {
    await this.ready()
    const { rows } = await this.pg.raw(
      `
        SELECT id, provider, status, created_at, updated_at
        FROM admin_mfa_factor
        WHERE user_id = ?
        ORDER BY created_at DESC
      `,
      [userId]
    )
    return rows || []
  }

  private async getEnabledFactor(userId: string): Promise<any | null> {
    await this.ready()
    const { rows } = await this.pg.raw(
      `
        SELECT *
        FROM admin_mfa_factor
        WHERE user_id = ? AND status = 'enabled'
        ORDER BY updated_at DESC
        LIMIT 1
      `,
      [userId]
    )
    return rows?.[0] || null
  }

  private async getLockout(
    userId: string
  ): Promise<{ failed_attempts: number; locked_until: Date | null }> {
    await this.ready()
    const { rows } = await this.pg.raw(
      `SELECT failed_attempts, locked_until FROM admin_mfa_lockout WHERE user_id = ?`,
      [userId]
    )
    const row = rows?.[0]
    if (!row) {
      return { failed_attempts: 0, locked_until: null }
    }
    const lockedUntil = row.locked_until ? new Date(row.locked_until) : null
    if (lockedUntil && lockedUntil.getTime() <= Date.now()) {
      return { failed_attempts: 0, locked_until: null }
    }
    return {
      failed_attempts: Number(row.failed_attempts) || 0,
      locked_until: lockedUntil,
    }
  }

  private async assertNotLockedOut(userId: string): Promise<void> {
    const lockout = await this.getLockout(userId)
    if (lockout.locked_until && lockout.locked_until.getTime() > Date.now()) {
      const retryAfterSeconds = Math.ceil(
        (lockout.locked_until.getTime() - Date.now()) / 1000
      )
      throw new MfaError(
        429,
        "MFA_LOCKED_OUT",
        `Too many failed MFA attempts. Account locked for ${retryAfterSeconds} seconds.`,
        {
          locked_until: lockout.locked_until.toISOString(),
          retry_after_seconds: retryAfterSeconds,
        }
      )
    }
  }

  private async recordFailedAttempt(
    userId: string,
    opts: AdminMfaOptions,
    reqMeta: RequestMeta,
    reason: string
  ): Promise<{ failed_attempts: number; locked_until: string | null }> {
    await this.ready()
    const current = await this.getLockout(userId)
    const nextAttempts = current.failed_attempts + 1
    const shouldLock = nextAttempts >= opts.max_attempts
    const lockedUntil = shouldLock
      ? new Date(Date.now() + opts.lockout_seconds * 1000)
      : null

    await this.pg.raw(
      `
        INSERT INTO admin_mfa_lockout (user_id, failed_attempts, locked_until, updated_at)
        VALUES (?, ?, ?, NOW())
        ON CONFLICT (user_id) DO UPDATE
        SET failed_attempts = EXCLUDED.failed_attempts,
            locked_until = EXCLUDED.locked_until,
            updated_at = NOW()
      `,
      [userId, nextAttempts, lockedUntil ? lockedUntil.toISOString() : null]
    )

    await this.logAudit({
      user_id: userId,
      event: shouldLock ? "mfa.locked_out" : "mfa.verify_failed",
      reqMeta,
      metadata: {
        reason,
        failed_attempts: nextAttempts,
        max_attempts: opts.max_attempts,
        locked_until: lockedUntil ? lockedUntil.toISOString() : null,
      },
    })

    return {
      failed_attempts: nextAttempts,
      locked_until: lockedUntil ? lockedUntil.toISOString() : null,
    }
  }

  private async resetLockout(userId: string): Promise<void> {
    await this.ready()
    await this.pg.raw(
      `
        DELETE FROM admin_mfa_lockout WHERE user_id = ?
      `,
      [userId]
    )
  }

  private async createVerifiedSession(
    userId: string,
    sessionHash: string,
    opts: AdminMfaOptions
  ): Promise<string> {
    await this.ready()
    const expiresAt = new Date(
      Date.now() + opts.session_ttl_seconds * 1000
    ).toISOString()

    await this.pg.raw(
      `
        INSERT INTO admin_mfa_session (id, user_id, session_token_hash, verified_at, expires_at)
        VALUES (?, ?, ?, NOW(), ?)
        ON CONFLICT (user_id, session_token_hash) DO UPDATE
        SET verified_at = NOW(),
            expires_at = EXCLUDED.expires_at
      `,
      [randomId("mfasess"), userId, sessionHash, expiresAt]
    )
    return expiresAt
  }

  private async replaceRecoveryCodes(
    userId: string,
    count: number
  ): Promise<string[]> {
    await this.ready()
    const plainCodes = generateRecoveryCodes(count)
    await this.pg.raw(
      `DELETE FROM admin_mfa_recovery_code WHERE user_id = ?`,
      [userId]
    )
    for (const code of plainCodes) {
      const { code_hash, salt } = hashRecoveryCode(code)
      await this.pg.raw(
        `
          INSERT INTO admin_mfa_recovery_code (id, user_id, code_hash, salt)
          VALUES (?, ?, ?, ?)
        `,
        [randomId("mfarc"), userId, code_hash, salt]
      )
    }
    return plainCodes
  }

  private async countRemainingRecoveryCodes(userId: string): Promise<number> {
    await this.ready()
    const { rows } = await this.pg.raw(
      `
        SELECT COUNT(*)::int AS cnt
        FROM admin_mfa_recovery_code
        WHERE user_id = ? AND used_at IS NULL
      `,
      [userId]
    )
    return Number(rows?.[0]?.cnt || 0)
  }

  async isSessionVerified(
    userId: string,
    sessionHash: string
  ): Promise<{ verified: boolean; expires_at: string | null }> {
    await this.ready()
    const factor = await this.getEnabledFactor(userId)
    if (!factor) {
      return { verified: false, expires_at: null }
    }
    const { rows } = await this.pg.raw(
      `
        SELECT expires_at
        FROM admin_mfa_session
        WHERE user_id = ? AND session_token_hash = ? AND expires_at > NOW()
        LIMIT 1
      `,
      [userId, sessionHash]
    )
    if (!rows?.[0]) {
      return { verified: false, expires_at: null }
    }
    return {
      verified: true,
      expires_at: new Date(rows[0].expires_at).toISOString(),
    }
  }

  async startTotpEnrollment(
    userId: string,
    accountName: string,
    opts: AdminMfaOptions
  ): Promise<{ factor: PublicMfaFactor; secret: string; otpauth_url: string }> {
    await this.ready()
    const existingEnabled = await this.getEnabledFactor(userId)
    if (existingEnabled) {
      throw new MfaError(
        409,
        "MFA_ALREADY_ENROLLED",
        "An active TOTP factor is already enabled for this account."
      )
    }

    const secret = generateTotpSecret(20)
    const encrypted = encryptSecret(secret, opts.encryption_key)
    const factorId = randomId("authmfafac")

    // Replace any stale pending enrollment
    await this.pg.raw(
      `DELETE FROM admin_mfa_factor WHERE user_id = ? AND status = 'pending'`,
      [userId]
    )

    const { rows } = await this.pg.raw(
      `
        INSERT INTO admin_mfa_factor
          (id, user_id, provider, status, encrypted_secret, iv, auth_tag)
        VALUES (?, ?, 'totp', 'pending', ?, ?, ?)
        RETURNING id, provider, status, created_at, updated_at
      `,
      [
        factorId,
        userId,
        encrypted.encrypted_secret,
        encrypted.iv,
        encrypted.auth_tag,
      ]
    )

    const otpauth_url = buildOtpAuthUrl({
      secret,
      accountName: accountName || userId,
      issuer: opts.issuer,
      digits: opts.digits,
      period: opts.period,
    })

    return {
      factor: rows[0],
      secret,
      otpauth_url,
    }
  }

  async verifyEnrollment(
    userId: string,
    factorId: string,
    code: string,
    sessionHash: string,
    reqMeta: RequestMeta,
    opts: AdminMfaOptions
  ): Promise<{
    factor: PublicMfaFactor
    recovery_codes: string[]
    expires_at: string
  }> {
    await this.ready()
    await this.assertNotLockedOut(userId)

    const { rows } = await this.pg.raw(
      `
        SELECT *
        FROM admin_mfa_factor
        WHERE id = ? AND user_id = ? AND status = 'pending'
        LIMIT 1
      `,
      [factorId, userId]
    )
    const factor = rows?.[0]
    if (!factor) {
      throw new MfaError(
        404,
        "MFA_FACTOR_NOT_FOUND",
        "Pending MFA factor not found for this user."
      )
    }

    const secret = decryptSecret(
      {
        encrypted_secret: factor.encrypted_secret,
        iv: factor.iv,
        auth_tag: factor.auth_tag,
      },
      opts.encryption_key
    )

    const check = verifyTotpCode(secret, code, {
      window: 1,
      lastUsedStep: null,
      digits: opts.digits,
      period: opts.period,
    })

    if (!check.valid || check.matchedStep === undefined) {
      const fail = await this.recordFailedAttempt(
        userId,
        opts,
        reqMeta,
        "invalid_enrollment_totp"
      )
      throw new MfaError(
        401,
        "INVALID_MFA_CODE",
        "Invalid 6-digit verification code. Check your authenticator app time and try again.",
        fail
      )
    }

    const updated = await this.pg.raw(
      `
        UPDATE admin_mfa_factor
        SET status = 'enabled', last_used_step = ?, updated_at = NOW()
        WHERE id = ? AND user_id = ?
        RETURNING id, provider, status, created_at, updated_at
      `,
      [check.matchedStep, factorId, userId]
    )

    await this.resetLockout(userId)
    const recovery_codes = await this.replaceRecoveryCodes(
      userId,
      opts.recovery_code_count
    )
    const expires_at = await this.createVerifiedSession(
      userId,
      sessionHash,
      opts
    )

    await this.logAudit({
      user_id: userId,
      event: "mfa.enrolled",
      reqMeta,
      metadata: {
        factor_id: factorId,
        provider: "totp",
        recovery_codes_generated: recovery_codes.length,
      },
    })

    return {
      factor: updated.rows[0],
      recovery_codes,
      expires_at,
    }
  }

  async createOrReuseChallenge(
    userId: string,
    sessionHash: string,
    opts: AdminMfaOptions
  ): Promise<MfaChallengeDTO> {
    await this.ready()
    const existing = await this.pg.raw(
      `
        SELECT id, methods, expires_at
        FROM admin_mfa_challenge
        WHERE user_id = ?
          AND session_token_hash = ?
          AND consumed_at IS NULL
          AND expires_at > NOW()
        ORDER BY created_at DESC
        LIMIT 1
      `,
      [userId, sessionHash]
    )

    if (existing.rows?.[0]) {
      return {
        id: existing.rows[0].id,
        methods: existing.rows[0].methods || ["totp", "recovery_code"],
        expires_at: new Date(existing.rows[0].expires_at).toISOString(),
      }
    }

    const id = randomId("authmfachal")
    const expiresAt = new Date(
      Date.now() + opts.challenge_ttl_seconds * 1000
    ).toISOString()
    const methods = ["totp", "recovery_code"]

    await this.pg.raw(
      `
        INSERT INTO admin_mfa_challenge (id, user_id, session_token_hash, methods, expires_at)
        VALUES (?, ?, ?, ?::jsonb, ?)
      `,
      [id, userId, sessionHash, JSON.stringify(methods), expiresAt]
    )

    return { id, methods, expires_at: expiresAt }
  }

  async verifyChallenge(
    userId: string,
    challengeId: string,
    method: "totp" | "recovery_code",
    code: string,
    sessionHash: string,
    reqMeta: RequestMeta,
    opts: AdminMfaOptions
  ): Promise<{ verified: true; expires_at: string; remaining_recovery_codes: number }> {
    await this.ready()
    await this.assertNotLockedOut(userId)

    const { rows } = await this.pg.raw(
      `
        SELECT *
        FROM admin_mfa_challenge
        WHERE id = ?
          AND user_id = ?
          AND session_token_hash = ?
          AND consumed_at IS NULL
        LIMIT 1
      `,
      [challengeId, userId, sessionHash]
    )
    const challenge = rows?.[0]
    if (!challenge) {
      throw new MfaError(
        404,
        "MFA_CHALLENGE_NOT_FOUND",
        "MFA challenge not found or does not belong to this login session."
      )
    }
    if (new Date(challenge.expires_at).getTime() <= Date.now()) {
      throw new MfaError(
        401,
        "MFA_CHALLENGE_EXPIRED",
        "This MFA challenge has expired. Please request a new challenge."
      )
    }

    if (method === "totp") {
      const factor = await this.getEnabledFactor(userId)
      if (!factor) {
        throw new MfaError(
          400,
          "MFA_NOT_ENROLLED",
          "No active TOTP factor is configured for this account."
        )
      }

      const secret = decryptSecret(
        {
          encrypted_secret: factor.encrypted_secret,
          iv: factor.iv,
          auth_tag: factor.auth_tag,
        },
        opts.encryption_key
      )

      const result = verifyTotpCode(secret, code, {
        window: 1,
        lastUsedStep: factor.last_used_step,
        digits: opts.digits,
        period: opts.period,
      })

      if (!result.valid || result.matchedStep === undefined) {
        const fail = await this.recordFailedAttempt(
          userId,
          opts,
          reqMeta,
          result.replayed ? "totp_replay_rejected" : "invalid_totp"
        )
        throw new MfaError(
          401,
          result.replayed ? "MFA_CODE_REPLAYED" : "INVALID_MFA_CODE",
          result.replayed
            ? "This code was already used. Wait for the next 30-second code."
            : "Invalid 6-digit verification code.",
          fail
        )
      }

      await this.pg.raw(
        `UPDATE admin_mfa_factor SET last_used_step = ?, updated_at = NOW() WHERE id = ?`,
        [result.matchedStep, factor.id]
      )
    } else if (method === "recovery_code") {
      const { rows: codes } = await this.pg.raw(
        `
          SELECT id, code_hash, salt
          FROM admin_mfa_recovery_code
          WHERE user_id = ? AND used_at IS NULL
        `,
        [userId]
      )
      const matched = (codes || []).find((row: any) =>
        verifyRecoveryCode(code, row.salt, row.code_hash)
      )
      if (!matched) {
        const fail = await this.recordFailedAttempt(
          userId,
          opts,
          reqMeta,
          "invalid_recovery_code"
        )
        throw new MfaError(
          401,
          "INVALID_RECOVERY_CODE",
          "Invalid or already-used recovery code.",
          fail
        )
      }

      await this.pg.raw(
        `UPDATE admin_mfa_recovery_code SET used_at = NOW() WHERE id = ?`,
        [matched.id]
      )

      await this.logAudit({
        user_id: userId,
        event: "mfa.recovery_code_used",
        reqMeta,
        metadata: { recovery_code_id: matched.id },
      })
    } else {
      throw new MfaError(400, "UNSUPPORTED_MFA_METHOD", "Unsupported MFA method.")
    }

    await this.pg.raw(
      `UPDATE admin_mfa_challenge SET consumed_at = NOW() WHERE id = ?`,
      [challengeId]
    )
    await this.resetLockout(userId)
    const expires_at = await this.createVerifiedSession(
      userId,
      sessionHash,
      opts
    )
    const remaining_recovery_codes = await this.countRemainingRecoveryCodes(userId)

    await this.logAudit({
      user_id: userId,
      event: "mfa.verified",
      reqMeta,
      metadata: { method, challenge_id: challengeId },
    })

    return { verified: true, expires_at, remaining_recovery_codes }
  }

  private async verifyLiveTotpForUser(
    userId: string,
    code: string,
    reqMeta: RequestMeta,
    opts: AdminMfaOptions,
    reason: string
  ): Promise<void> {
    await this.assertNotLockedOut(userId)
    const factor = await this.getEnabledFactor(userId)
    if (!factor) {
      throw new MfaError(400, "MFA_NOT_ENROLLED", "No active MFA factor found.")
    }

    const secret = decryptSecret(
      {
        encrypted_secret: factor.encrypted_secret,
        iv: factor.iv,
        auth_tag: factor.auth_tag,
      },
      opts.encryption_key
    )
    const result = verifyTotpCode(secret, code, {
      window: 1,
      lastUsedStep: factor.last_used_step,
      digits: opts.digits,
      period: opts.period,
    })

    if (!result.valid || result.matchedStep === undefined) {
      const fail = await this.recordFailedAttempt(userId, opts, reqMeta, reason)
      throw new MfaError(
        401,
        result.replayed ? "MFA_CODE_REPLAYED" : "INVALID_MFA_CODE",
        result.replayed
          ? "This code was already used. Wait for the next 30-second code."
          : "Invalid 6-digit verification code.",
        fail
      )
    }

    await this.pg.raw(
      `UPDATE admin_mfa_factor SET last_used_step = ?, updated_at = NOW() WHERE id = ?`,
      [result.matchedStep, factor.id]
    )
    await this.resetLockout(userId)
  }

  async regenerateRecoveryCodes(
    userId: string,
    currentTotpCode: string,
    reqMeta: RequestMeta,
    opts: AdminMfaOptions
  ): Promise<string[]> {
    await this.ready()
    await this.verifyLiveTotpForUser(
      userId,
      currentTotpCode,
      reqMeta,
      opts,
      "invalid_totp_for_recovery_regen"
    )
    const recovery_codes = await this.replaceRecoveryCodes(
      userId,
      opts.recovery_code_count
    )
    await this.logAudit({
      user_id: userId,
      event: "mfa.recovery_codes_regenerated",
      reqMeta,
      metadata: { count: recovery_codes.length },
    })
    return recovery_codes
  }

  async disableFactor(
    userId: string,
    factorId: string,
    payload: { method?: "totp" | "recovery_code"; code?: string },
    reqMeta: RequestMeta,
    opts: AdminMfaOptions
  ): Promise<{ deleted: true; id: string }> {
    await this.ready()
    if (opts.mandatory) {
      throw new MfaError(
        403,
        "MFA_MANDATORY",
        "Two-factor authentication is mandatory and cannot be disabled by users."
      )
    }

    if (opts.disable_policy === "challenge") {
      if (!payload?.code) {
        throw new MfaError(
          400,
          "MFA_CODE_REQUIRED",
          "A current 6-digit verification code is required to disable MFA."
        )
      }
      await this.verifyLiveTotpForUser(
        userId,
        payload.code,
        reqMeta,
        opts,
        "invalid_totp_for_disable"
      )
    }

    await this.pg.raw(
      `DELETE FROM admin_mfa_factor WHERE id = ? AND user_id = ?`,
      [factorId, userId]
    )
    await this.pg.raw(
      `DELETE FROM admin_mfa_recovery_code WHERE user_id = ?`,
      [userId]
    )
    await this.pg.raw(
      `DELETE FROM admin_mfa_session WHERE user_id = ?`,
      [userId]
    )
    await this.logAudit({
      user_id: userId,
      event: "mfa.disabled",
      reqMeta,
      metadata: { factor_id: factorId },
    })
    return { deleted: true, id: factorId }
  }

  async adminResetUserMfa(
    callerUserId: string,
    targetUserId: string,
    callerTotpCode: string,
    reason: string,
    reqMeta: RequestMeta,
    opts: AdminMfaOptions
  ): Promise<{ reset: true; target_user_id: string }> {
    await this.ready()
    await this.verifyLiveTotpForUser(
      callerUserId,
      callerTotpCode,
      reqMeta,
      opts,
      "invalid_caller_totp_for_reset"
    )

    await this.pg.raw(`DELETE FROM admin_mfa_factor WHERE user_id = ?`, [targetUserId])
    await this.pg.raw(`DELETE FROM admin_mfa_recovery_code WHERE user_id = ?`, [targetUserId])
    await this.pg.raw(`DELETE FROM admin_mfa_session WHERE user_id = ?`, [targetUserId])
    await this.pg.raw(`DELETE FROM admin_mfa_challenge WHERE user_id = ?`, [targetUserId])
    await this.pg.raw(`DELETE FROM admin_mfa_lockout WHERE user_id = ?`, [targetUserId])

    await this.logAudit({
      user_id: targetUserId,
      actor_id: callerUserId,
      event: "mfa.admin_reset",
      reqMeta,
      metadata: { reason: reason || "emergency_reset" },
    })

    return { reset: true, target_user_id: targetUserId }
  }

  async getStatus(
    userId: string,
    sessionHash: string,
    email: string | null,
    opts: AdminMfaOptions
  ): Promise<MfaStatusDTO> {
    await this.ready()
    const enabledFactor = await this.getEnabledFactor(userId)
    const enrolled = Boolean(enabledFactor)
    const sessionState = enrolled
      ? await this.isSessionVerified(userId, sessionHash)
      : { verified: false, expires_at: null }
    const lockout = await this.getLockout(userId)
    const remaining_recovery_codes = enrolled
      ? await this.countRemainingRecoveryCodes(userId)
      : 0

    let active_challenge: MfaChallengeDTO | null = null
    if (enrolled && !sessionState.verified) {
      active_challenge = await this.createOrReuseChallenge(
        userId,
        sessionHash,
        opts
      )
    }

    return {
      mandatory: opts.mandatory,
      enrolled,
      verified: sessionState.verified,
      expires_at: sessionState.expires_at,
      locked_until: lockout.locked_until
        ? lockout.locked_until.toISOString()
        : null,
      failed_attempts: lockout.failed_attempts,
      max_attempts: opts.max_attempts,
      remaining_recovery_codes,
      active_challenge,
      issuer: opts.issuer,
      email,
    }
  }

  async listAuditLogs(
    limit = 50,
    offset = 0
  ): Promise<{ logs: any[]; count: number }> {
    await this.ready()
    const safeLimit = Math.min(Math.max(Number(limit) || 50, 1), 200)
    const safeOffset = Math.max(Number(offset) || 0, 0)

    const [{ rows }, { rows: countRows }] = await Promise.all([
      this.pg.raw(
        `
          SELECT id, user_id, actor_id, event, ip, user_agent, metadata, created_at
          FROM admin_mfa_audit_log
          ORDER BY created_at DESC
          LIMIT ? OFFSET ?
        `,
        [safeLimit, safeOffset]
      ),
      this.pg.raw(`SELECT COUNT(*)::int AS cnt FROM admin_mfa_audit_log`),
    ])

    return {
      logs: rows || [],
      count: Number(countRows?.[0]?.cnt || 0),
    }
  }
}
