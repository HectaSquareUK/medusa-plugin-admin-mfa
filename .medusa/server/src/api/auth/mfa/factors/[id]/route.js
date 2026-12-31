"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DELETE = DELETE;
const config_1 = require("../../../../../utils/config");
const helpers_1 = require("../../../../helpers");
async function DELETE(req, res) {
    const userId = (0, helpers_1.getAuthenticatedUserId)(req);
    if (!userId) {
        return res.status(401).json({ message: "Unauthorized" });
    }
    const factorId = String(req.params.id || "");
    if (!factorId) {
        return res.status(400).json({ message: "Factor id is required." });
    }
    try {
        const options = (0, config_1.resolveAdminMfaOptions)(req);
        const reqMeta = (0, config_1.resolveRequestMeta)(req);
        const service = (0, helpers_1.getMfaService)(req);
        const body = (req.body || {});
        const result = await service.disableFactor(userId, factorId, body, reqMeta, options);
        return res.json(result);
    }
    catch (err) {
        return (0, helpers_1.handleMfaError)(res, err);
    }
}
