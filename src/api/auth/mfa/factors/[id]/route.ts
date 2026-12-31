import { MedusaRequest, MedusaResponse } from "@medusajs/framework/http"
import {
  resolveAdminMfaOptions,
  resolveRequestMeta,
} from "../../../../../utils/config"
import {
  getAuthenticatedUserId,
  getMfaService,
  handleMfaError,
} from "../../../../helpers"

export async function DELETE(req: MedusaRequest, res: MedusaResponse) {
  const userId = getAuthenticatedUserId(req)
  if (!userId) {
    return res.status(401).json({ message: "Unauthorized" })
  }

  const factorId = String(req.params.id || "")
  if (!factorId) {
    return res.status(400).json({ message: "Factor id is required." })
  }

  try {
    const options = resolveAdminMfaOptions(req)
    const reqMeta = resolveRequestMeta(req)
    const service = getMfaService(req)
    const body = (req.body || {}) as {
      method?: "totp" | "recovery_code"
      code?: string
    }

    const result = await service.disableFactor(
      userId,
      factorId,
      body,
      reqMeta,
      options
    )
    return res.json(result)
  } catch (err) {
    return handleMfaError(res, err)
  }
}
