import { MedusaRequest, MedusaResponse } from "@medusajs/framework/http"
import { z } from "zod"
import {
  resolveAdminMfaOptions,
  resolveRequestMeta,
} from "../../../../../utils/config"
import {
  getAuthenticatedUserId,
  getMfaService,
  handleMfaError,
} from "../../../../helpers"

const ResetMfaSchema = z.object({
  code: z.string().min(6).max(12),
  reason: z.string().min(4).max(500),
})

export async function POST(req: MedusaRequest, res: MedusaResponse) {
  const callerUserId = getAuthenticatedUserId(req)
  if (!callerUserId) {
    return res.status(401).json({ message: "Unauthorized" })
  }

  const targetUserId = String(req.params.userId || "")
  if (!targetUserId) {
    return res.status(400).json({ message: "Target userId is required." })
  }

  const parsed = ResetMfaSchema.safeParse(req.body || {})
  if (!parsed.success) {
    return res.status(400).json({
      code: "INVALID_REQUEST",
      message: "Your current 6-digit MFA code and a reset reason are required.",
      issues: parsed.error.issues,
    })
  }

  try {
    const options = resolveAdminMfaOptions(req)
    const reqMeta = resolveRequestMeta(req)
    const service = getMfaService(req)

    const result = await service.adminResetUserMfa(
      callerUserId,
      targetUserId,
      parsed.data.code,
      parsed.data.reason,
      reqMeta,
      options
    )

    return res.json(result)
  } catch (err) {
    return handleMfaError(res, err)
  }
}
