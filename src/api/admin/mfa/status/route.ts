import { MedusaRequest, MedusaResponse } from "@medusajs/framework/http"
import {
  resolveAdminMfaOptions,
  resolveSessionTokenHash,
} from "../../../../utils/config"
import {
  getAuthenticatedUserId,
  getMfaService,
  getUserEmail,
  handleMfaError,
} from "../../../helpers"

export async function GET(req: MedusaRequest, res: MedusaResponse) {
  const userId = getAuthenticatedUserId(req)
  if (!userId) {
    return res.status(401).json({ message: "Unauthorized" })
  }

  try {
    const options = resolveAdminMfaOptions(req)
    const sessionHash = resolveSessionTokenHash(req)
    const service = getMfaService(req)
    const email = await getUserEmail(req, userId)
    const status = await service.getStatus(userId, sessionHash, email, options)
    return res.json(status)
  } catch (err) {
    return handleMfaError(res, err)
  }
}
