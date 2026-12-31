"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.POST = POST;
const zod_1 = require("zod");
const config_1 = require("../../../../utils/config");
const helpers_1 = require("../../../helpers");
const RegenerateCodesSchema = zod_1.z.object({
    code: zod_1.z.string().min(6).max(12),
});
async function POST(req, res) {
    const userId = (0, helpers_1.getAuthenticatedUserId)(req);
    if (!userId) {
        return res.status(401).json({ message: "Unauthorized" });
    }
    const parsed = RegenerateCodesSchema.safeParse(req.body || {});
    if (!parsed.success) {
        return res.status(400).json({
            code: "INVALID_REQUEST",
            message: "A current 6-digit authenticator code is required to regenerate recovery codes.",
            issues: parsed.error.issues,
        });
    }
    try {
        const options = (0, config_1.resolveAdminMfaOptions)(req);
        const reqMeta = (0, config_1.resolveRequestMeta)(req);
        const service = (0, helpers_1.getMfaService)(req);
        const recovery_codes = await service.regenerateRecoveryCodes(userId, parsed.data.code, reqMeta, options);
        return res.json({ recovery_codes });
    }
    catch (err) {
        return (0, helpers_1.handleMfaError)(res, err);
    }
}
