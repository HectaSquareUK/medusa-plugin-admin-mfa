"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.POST = POST;
const zod_1 = require("zod");
const config_1 = require("../../../../../utils/config");
const helpers_1 = require("../../../../helpers");
const ResetMfaSchema = zod_1.z.object({
    code: zod_1.z.string().min(6).max(12),
    reason: zod_1.z.string().min(4).max(500),
});
async function POST(req, res) {
    const callerUserId = (0, helpers_1.getAuthenticatedUserId)(req);
    if (!callerUserId) {
        return res.status(401).json({ message: "Unauthorized" });
    }
    const targetUserId = String(req.params.userId || "");
    if (!targetUserId) {
        return res.status(400).json({ message: "Target userId is required." });
    }
    const parsed = ResetMfaSchema.safeParse(req.body || {});
    if (!parsed.success) {
        return res.status(400).json({
            code: "INVALID_REQUEST",
            message: "Your current 6-digit MFA code and a reset reason are required.",
            issues: parsed.error.issues,
        });
    }
    try {
        const options = (0, config_1.resolveAdminMfaOptions)(req);
        const reqMeta = (0, config_1.resolveRequestMeta)(req);
        const service = (0, helpers_1.getMfaService)(req);
        const result = await service.adminResetUserMfa(callerUserId, targetUserId, parsed.data.code, parsed.data.reason, reqMeta, options);
        return res.json(result);
    }
    catch (err) {
        return (0, helpers_1.handleMfaError)(res, err);
    }
}
