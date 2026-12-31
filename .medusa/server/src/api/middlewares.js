"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const http_1 = require("@medusajs/framework/http");
const config_1 = require("../utils/config");
const helpers_1 = require("./helpers");
const ADMIN_READ_ONLY_ALLOWLIST = new Set([
    "/admin/users/me",
    "/admin/feature-flags",
    "/admin/stores",
    "/admin/mfa/status",
]);
function isAllowlistedPath(pathname, method = "GET") {
    const clean = pathname.split("?")[0].replace(/\/+$/, "") || "/";
    if (method.toUpperCase() === "GET" && ADMIN_READ_ONLY_ALLOWLIST.has(clean)) {
        return true;
    }
    if (clean.startsWith("/auth/mfa"))
        return true;
    if (clean === "/auth/session")
        return true;
    return false;
}
function createMandatoryMfaGuard() {
    return async (req, res, next) => {
        const pathname = req.originalUrl || req.path || "";
        if (isAllowlistedPath(pathname, req.method)) {
            return next();
        }
        const auth = req.auth_context;
        if (!auth) {
            // Unauthenticated requests are handled by Medusa's own auth middleware.
            return next();
        }
        const options = (0, config_1.resolveAdminMfaOptions)(req);
        if (auth.actor_type !== "user") {
            // Exempt machine API keys when configured.
            if (options.exempt_api_keys) {
                return next();
            }
            return next();
        }
        const userId = (0, helpers_1.getAuthenticatedUserId)(req);
        if (!userId) {
            return next();
        }
        try {
            const service = (0, helpers_1.getMfaService)(req);
            const sessionHash = (0, config_1.resolveSessionTokenHash)(req);
            const factors = await service.listFactors(userId);
            const hasEnabledFactor = factors.some((f) => f.status === "enabled");
            if (!hasEnabledFactor) {
                if (!options.mandatory) {
                    return next();
                }
                return res.status(403).json({
                    code: "MFA_ENROLLMENT_REQUIRED",
                    message: "Two-factor authentication (TOTP) is mandatory for all admin accounts. Please enroll to continue.",
                    enroll_url: "/app/security-mfa",
                });
            }
            const sessionState = await service.isSessionVerified(userId, sessionHash);
            if (!sessionState.verified) {
                const challenge = await service.createOrReuseChallenge(userId, sessionHash, options);
                return res.status(403).json({
                    code: "MFA_REQUIRED",
                    message: "Multi-factor verification is required for this session.",
                    mfa_challenge: challenge,
                    verify_url: "/app/security-mfa",
                });
            }
            return next();
        }
        catch (err) {
            return (0, helpers_1.handleMfaError)(res, err);
        }
    };
}
exports.default = (0, http_1.defineMiddlewares)({
    routes: [
        // Ensure /auth/mfa/* accepts authenticated admin sessions or bearer JWTs
        {
            matcher: "/auth/mfa*",
            middlewares: [(0, http_1.authenticate)("user", ["session", "bearer"])],
        },
        // Fail-closed mandatory MFA enforcement across all /admin/* endpoints
        {
            matcher: "/admin*",
            middlewares: [createMandatoryMfaGuard()],
        },
    ],
});
