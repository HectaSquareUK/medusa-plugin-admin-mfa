"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.getMfaService = getMfaService;
exports.getAuthenticatedUserId = getAuthenticatedUserId;
exports.getUserEmail = getUserEmail;
exports.handleMfaError = handleMfaError;
const utils_1 = require("@medusajs/framework/utils");
const mfa_service_1 = require("../services/mfa-service");
function getMfaService(req) {
    const pg = req.scope.resolve(utils_1.ContainerRegistrationKeys.PG_CONNECTION);
    return new mfa_service_1.AdminMfaService(pg);
}
function getAuthenticatedUserId(req) {
    const auth = req.auth_context;
    if (!auth || auth.actor_type !== "user" || !auth.actor_id) {
        return null;
    }
    return String(auth.actor_id);
}
async function getUserEmail(req, userId) {
    try {
        const pg = req.scope.resolve(utils_1.ContainerRegistrationKeys.PG_CONNECTION);
        const { rows } = await pg.raw(`SELECT email FROM "user" WHERE id = ? LIMIT 1`, [userId]);
        return rows?.[0]?.email || null;
    }
    catch {
        return null;
    }
}
function handleMfaError(res, err) {
    if (err instanceof mfa_service_1.MfaError) {
        return res.status(err.status).json({
            code: err.code,
            message: err.message,
            ...(err.extra || {}),
        });
    }
    return res.status(500).json({
        code: "MFA_INTERNAL_ERROR",
        message: err?.message || "Unexpected MFA error.",
    });
}
