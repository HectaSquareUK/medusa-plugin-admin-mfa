"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.GET = GET;
const helpers_1 = require("../../../helpers");
async function GET(req, res) {
    const userId = (0, helpers_1.getAuthenticatedUserId)(req);
    if (!userId) {
        return res.status(401).json({ message: "Unauthorized" });
    }
    try {
        const service = (0, helpers_1.getMfaService)(req);
        const limit = Number(req.query?.limit) || 50;
        const offset = Number(req.query?.offset) || 0;
        const result = await service.listAuditLogs(limit, offset);
        return res.json(result);
    }
    catch (err) {
        return (0, helpers_1.handleMfaError)(res, err);
    }
}
