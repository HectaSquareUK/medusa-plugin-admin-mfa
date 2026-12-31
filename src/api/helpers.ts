import { MedusaRequest, MedusaResponse } from "@medusajs/framework/http"
import { ContainerRegistrationKeys } from "@medusajs/framework/utils"
import { AdminMfaService, MfaError } from "../services/mfa-service"

export function getMfaService(req: MedusaRequest): AdminMfaService {
  const pg = req.scope.resolve(ContainerRegistrationKeys.PG_CONNECTION) as any
  return new AdminMfaService(pg)
}

export function getAuthenticatedUserId(req: MedusaRequest): string | null {
  const auth = (req as any).auth_context
  if (!auth || auth.actor_type !== "user" || !auth.actor_id) {
    return null
  }
  return String(auth.actor_id)
}

export async function getUserEmail(
  req: MedusaRequest,
  userId: string
): Promise<string | null> {
  try {
    const pg = req.scope.resolve(ContainerRegistrationKeys.PG_CONNECTION) as any
    const { rows } = await pg.raw(
      `SELECT email FROM "user" WHERE id = ? LIMIT 1`,
      [userId]
    )
    return rows?.[0]?.email || null
  } catch {
    return null
  }
}

export function handleMfaError(res: MedusaResponse, err: any) {
  if (err instanceof MfaError) {
    return res.status(err.status).json({
      code: err.code,
      message: err.message,
      ...(err.extra || {}),
    })
  }
  return res.status(500).json({
    code: "MFA_INTERNAL_ERROR",
    message: err?.message || "Unexpected MFA error.",
  })
}
