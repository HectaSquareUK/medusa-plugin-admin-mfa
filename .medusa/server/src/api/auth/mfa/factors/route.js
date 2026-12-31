"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.GET = GET;
exports.POST = POST;
const zod_1 = require("zod");
const config_1 = require("../../../../utils/config");
const helpers_1 = require("../../../helpers");
const StartEnrollmentSchema = zod_1.z.object({
    provider: zod_1.z.literal("totp").default("totp"),
});
async function GET(req, res) {
    const userId = (0, helpers_1.getAuthenticatedUserId)(req);
    if (!userId) {
        return res.status(401).json({ message: "Unauthorized" });
    }
    try {
        const service = (0, helpers_1.getMfaService)(req);
        const factors = await service.listFactors(userId);
        return res.json({ factors });
    }
    catch (err) {
        return (0, helpers_1.handleMfaError)(res, err);
    }
}
async function POST(req, res) {
    const userId = (0, helpers_1.getAuthenticatedUserId)(req);
    if (!userId) {
        return res.status(401).json({ message: "Unauthorized" });
    }
    const parsed = StartEnrollmentSchema.safeParse(req.body || {});
    if (!parsed.success) {
        return res.status(400).json({
            code: "INVALID_REQUEST",
            message: "Only provider 'totp' is supported.",
            issues: parsed.error.issues,
        });
    }
    try {
        const options = (0, config_1.resolveAdminMfaOptions)(req);
        const service = (0, helpers_1.getMfaService)(req);
        const email = (await (0, helpers_1.getUserEmail)(req, userId)) || userId;
        const enrollment = await service.startTotpEnrollment(userId, email, options);
        return res.status(201).json({
            factor: enrollment.factor,
            secret: enrollment.secret,
            otpauth_url: enrollment.otpauth_url,
            issuer: options.issuer,
        });
    }
    catch (err) {
        return (0, helpers_1.handleMfaError)(res, err);
    }
}
