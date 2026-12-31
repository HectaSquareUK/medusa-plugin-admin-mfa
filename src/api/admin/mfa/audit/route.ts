import { MedusaRequest, MedusaResponse } from "@medusajs/framework/http"
import {
  getAuthenticatedUserId,
  getMfaService,
  handleMfaError,
} from "../../../helpers"

export async function GET(req: MedusaRequest, res: MedusaResponse) {
  const userId = getAuthenticatedUserId(req)
  if (!userId) {
    return res.status(401).json({ message: "Unauthorized" })
  }

  try {
    const service = getMfaService(req)
    const limit = Number(req.query?.limit) || 50
    const offset = Number(req.query?.offset) || 0
    const result = await service.listAuditLogs(limit, offset)
    return res.json(result)
  } catch (err) {
    return handleMfaError(res, err)
  }
}
