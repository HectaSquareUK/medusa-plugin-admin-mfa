import { MedusaRequest, MedusaResponse } from "@medusajs/framework/http"
import { z } from "zod"
import {
  resolveAdminMfaOptions,
  resolveRequestMeta,
  resolveSessionTokenHash,
} from "../../../../../../utils/config"
import {
  getAuthenticatedUserId,
  getMfaService,
  handleMfaError,
} from "../../../../../helpers"

const VerifyEnrollmentSchema = z.object({
  code: z.string().min(6).max(12),
})

export async function POST(req: MedusaRequest, res: MedusaResponse) {
  const userId = getAuthenticatedUserId(req)
  if (!userId) {
    return res.status(401).json({ message: "Unauthorized" })
  }

  const parsed = VerifyEnrollmentSchema.safeParse(req.body || {})
  if (!parsed.success) {
    return res.status(400).json({
      code: "INVALID_REQUEST",
      message: "Verification code is required.",
      issues: parsed.error.issues,
    })
  }

  const factorId = String(req.params.id || "")
  if (!factorId) {
    return res.status(400).json({ message: "Factor id is required." })
  }

  try {
    const options = resolveAdminMfaOptions(req)
    const sessionHash = resolveSessionTokenHash(req)
    const reqMeta = resolveRequestMeta(req)
    const service = getMfaService(req)

    const result = await service.verifyEnrollment(
      userId,
      factorId,
      parsed.data.code,
      sessionHash,
      reqMeta,
      options
    )

    return res.json(result)
  } catch (err) {
    return handleMfaError(res, err)
  }
}
