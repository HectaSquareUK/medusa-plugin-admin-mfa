"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.POST = POST;
const zod_1 = require("zod");
const config_1 = require("../../../../../../utils/config");
const helpers_1 = require("../../../../../helpers");
const VerifyEnrollmentSchema = zod_1.z.object({
    code: zod_1.z.string().min(6).max(12),
});
async function POST(req, res) {
    const userId = (0, helpers_1.getAuthenticatedUserId)(req);
    if (!userId) {
        return res.status(401).json({ message: "Unauthorized" });
    }
    const parsed = VerifyEnrollmentSchema.safeParse(req.body || {});
    if (!parsed.success) {
        return res.status(400).json({
            code: "INVALID_REQUEST",
            message: "Verification code is required.",
            issues: parsed.error.issues,
        });
    }
    const factorId = String(req.params.id || "");
    if (!factorId) {
        return res.status(400).json({ message: "Factor id is required." });
    }
    try {
        const options = (0, config_1.resolveAdminMfaOptions)(req);
        const sessionHash = (0, config_1.resolveSessionTokenHash)(req);
        const reqMeta = (0, config_1.resolveRequestMeta)(req);
        const service = (0, helpers_1.getMfaService)(req);
        const result = await service.verifyEnrollment(userId, factorId, parsed.data.code, sessionHash, reqMeta, options);
        return res.json(result);
    }
    catch (err) {
        return (0, helpers_1.handleMfaError)(res, err);
    }
}
