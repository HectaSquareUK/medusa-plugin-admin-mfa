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

const VerifyChallengeSchema = z.object({
  method: z.enum(["totp", "recovery_code"]).default("totp"),
  code: z.string().min(6).max(32),
})

export async function POST(req: MedusaRequest, res: MedusaResponse) {
  const userId = getAuthenticatedUserId(req)
  if (!userId) {
    return res.status(401).json({ message: "Unauthorized" })
  }

  const parsed = VerifyChallengeSchema.safeParse(req.body || {})
  if (!parsed.success) {
    return res.status(400).json({
      code: "INVALID_REQUEST",
      message: "Method and verification code are required.",
      issues: parsed.error.issues,
    })
  }

  const challengeId = String(req.params.id || "")
  if (!challengeId) {
    return res.status(400).json({ message: "Challenge id is required." })
  }

  try {
    const options = resolveAdminMfaOptions(req)
    const sessionHash = resolveSessionTokenHash(req)
    const reqMeta = resolveRequestMeta(req)
    const service = getMfaService(req)

    const result = await service.verifyChallenge(
      userId,
      challengeId,
      parsed.data.method,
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
