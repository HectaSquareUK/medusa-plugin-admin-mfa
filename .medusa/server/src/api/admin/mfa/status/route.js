"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.GET = GET;
const config_1 = require("../../../../utils/config");
const helpers_1 = require("../../../helpers");
async function GET(req, res) {
    const userId = (0, helpers_1.getAuthenticatedUserId)(req);
    if (!userId) {
        return res.status(401).json({ message: "Unauthorized" });
    }
    try {
        const options = (0, config_1.resolveAdminMfaOptions)(req);
        const sessionHash = (0, config_1.resolveSessionTokenHash)(req);
        const service = (0, helpers_1.getMfaService)(req);
        const email = await (0, helpers_1.getUserEmail)(req, userId);
        const status = await service.getStatus(userId, sessionHash, email, options);
        return res.json(status);
    }
    catch (err) {
        return (0, helpers_1.handleMfaError)(res, err);
    }
}
