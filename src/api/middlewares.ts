import {
  authenticate,
  defineMiddlewares,
  MedusaNextFunction,
  MedusaRequest,
  MedusaResponse,
} from "@medusajs/framework/http"
import {
  resolveAdminMfaOptions,
  resolveSessionTokenHash,
} from "../utils/config"
import { getAuthenticatedUserId, getMfaService, handleMfaError } from "./helpers"

const ADMIN_READ_ONLY_ALLOWLIST = new Set([
  "/admin/users/me",
  "/admin/feature-flags",
  "/admin/stores",
  "/admin/mfa/status",
])

function isAllowlistedPath(pathname: string, method = "GET"): boolean {
  const clean = pathname.split("?")[0].replace(/\/+$/, "") || "/"
  if (method.toUpperCase() === "GET" && ADMIN_READ_ONLY_ALLOWLIST.has(clean)) {
    return true
  }
  if (clean.startsWith("/auth/mfa")) return true
  if (clean === "/auth/session") return true
  return false
}

function createMandatoryMfaGuard() {
  return async (
    req: MedusaRequest,
    res: MedusaResponse,
    next: MedusaNextFunction
  ) => {
    const pathname = req.originalUrl || req.path || ""
    if (isAllowlistedPath(pathname, req.method)) {
      return next()
    }

    const auth = (req as any).auth_context
    if (!auth) {
      // Unauthenticated requests are handled by Medusa's own auth middleware.
      return next()
    }

    const options = resolveAdminMfaOptions(req)
    if (auth.actor_type !== "user") {
      // Exempt machine API keys when configured.
      if (options.exempt_api_keys) {
        return next()
      }
      return next()
    }

    const userId = getAuthenticatedUserId(req)
    if (!userId) {
      return next()
    }

    try {
      const service = getMfaService(req)
      const sessionHash = resolveSessionTokenHash(req)
      const factors = await service.listFactors(userId)
      const hasEnabledFactor = factors.some((f) => f.status === "enabled")

      if (!hasEnabledFactor) {
        if (!options.mandatory) {
          return next()
        }
        return res.status(403).json({
          code: "MFA_ENROLLMENT_REQUIRED",
          message:
            "Two-factor authentication (TOTP) is mandatory for all admin accounts. Please enroll to continue.",
          enroll_url: "/app/security-mfa",
        })
      }

      const sessionState = await service.isSessionVerified(userId, sessionHash)
      if (!sessionState.verified) {
        const challenge = await service.createOrReuseChallenge(
          userId,
          sessionHash,
          options
        )
        return res.status(403).json({
          code: "MFA_REQUIRED",
          message:
            "Multi-factor verification is required for this session.",
          mfa_challenge: challenge,
          verify_url: "/app/security-mfa",
        })
      }

      return next()
    } catch (err) {
      return handleMfaError(res, err)
    }
  }
}

export default defineMiddlewares({
  routes: [
    // Ensure /auth/mfa/* accepts authenticated admin sessions or bearer JWTs
    {
      matcher: "/auth/mfa*",
      middlewares: [authenticate("user", ["session", "bearer"])],
    },
    // Fail-closed mandatory MFA enforcement across all /admin/* endpoints
    {
      matcher: "/admin*",
      middlewares: [createMandatoryMfaGuard()],
    },
  ],
})
