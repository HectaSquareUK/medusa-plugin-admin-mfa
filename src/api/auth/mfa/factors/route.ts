import { MedusaRequest, MedusaResponse } from "@medusajs/framework/http"
import { z } from "zod"
import { resolveAdminMfaOptions } from "../../../../utils/config"
import {
  getAuthenticatedUserId,
  getMfaService,
  getUserEmail,
  handleMfaError,
} from "../../../helpers"

const StartEnrollmentSchema = z.object({
  provider: z.literal("totp").default("totp"),
})

export async function GET(req: MedusaRequest, res: MedusaResponse) {
  const userId = getAuthenticatedUserId(req)
  if (!userId) {
    return res.status(401).json({ message: "Unauthorized" })
  }
  try {
    const service = getMfaService(req)
    const factors = await service.listFactors(userId)
    return res.json({ factors })
  } catch (err) {
    return handleMfaError(res, err)
  }
}

export async function POST(req: MedusaRequest, res: MedusaResponse) {
  const userId = getAuthenticatedUserId(req)
  if (!userId) {
    return res.status(401).json({ message: "Unauthorized" })
  }

  const parsed = StartEnrollmentSchema.safeParse(req.body || {})
  if (!parsed.success) {
    return res.status(400).json({
      code: "INVALID_REQUEST",
      message: "Only provider 'totp' is supported.",
      issues: parsed.error.issues,
    })
  }

  try {
    const options = resolveAdminMfaOptions(req)
    const service = getMfaService(req)
    const email = (await getUserEmail(req, userId)) || userId
    const enrollment = await service.startTotpEnrollment(userId, email, options)

    return res.status(201).json({
      factor: enrollment.factor,
      secret: enrollment.secret,
      otpauth_url: enrollment.otpauth_url,
      issuer: options.issuer,
    })
  } catch (err) {
    return handleMfaError(res, err)
  }
}
