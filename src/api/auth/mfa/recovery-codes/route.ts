import { MedusaRequest, MedusaResponse } from "@medusajs/framework/http"
import { z } from "zod"
import {
  resolveAdminMfaOptions,
  resolveRequestMeta,
} from "../../../../utils/config"
import {
  getAuthenticatedUserId,
  getMfaService,
  handleMfaError,
} from "../../../helpers"

const RegenerateCodesSchema = z.object({
  code: z.string().min(6).max(12),
})

export async function POST(req: MedusaRequest, res: MedusaResponse) {
  const userId = getAuthenticatedUserId(req)
  if (!userId) {
    return res.status(401).json({ message: "Unauthorized" })
  }

  const parsed = RegenerateCodesSchema.safeParse(req.body || {})
  if (!parsed.success) {
    return res.status(400).json({
      code: "INVALID_REQUEST",
      message: "A current 6-digit authenticator code is required to regenerate recovery codes.",
      issues: parsed.error.issues,
    })
  }

  try {
    const options = resolveAdminMfaOptions(req)
    const reqMeta = resolveRequestMeta(req)
    const service = getMfaService(req)
    const recovery_codes = await service.regenerateRecoveryCodes(
      userId,
      parsed.data.code,
      reqMeta,
      options
    )
    return res.json({ recovery_codes })
  } catch (err) {
    return handleMfaError(res, err)
  }
}
