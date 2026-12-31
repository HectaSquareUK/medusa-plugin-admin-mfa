"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.resolveAdminMfaOptions = resolveAdminMfaOptions;
exports.resolveSessionTokenHash = resolveSessionTokenHash;
exports.resolveRequestMeta = resolveRequestMeta;
const utils_1 = require("@medusajs/framework/utils");
const crypto_1 = require("./crypto");
const DEFAULT_OPTIONS = {
    issuer: "HectaStation",
    mandatory: true,
    challenge_ttl_seconds: 300,
    session_ttl_seconds: 28800,
    max_attempts: 5,
    lockout_seconds: 900,
    recovery_code_count: 10,
    disable_policy: "challenge",
    exempt_api_keys: true,
    digits: 6,
    period: 30,
};
const PLUGIN_NAME = "@hectasquare/medusa-plugin-admin-mfa";
function findPluginOptions(req) {
    try {
        const configModule = req.scope.resolve(utils_1.ContainerRegistrationKeys.CONFIG_MODULE);
        const plugins = configModule?.plugins || [];
        for (const p of plugins) {
            if (typeof p === "string")
                continue;
            if (p?.resolve === PLUGIN_NAME ||
                (typeof p?.resolve === "string" &&
                    p.resolve.includes("medusa-plugin-admin-mfa"))) {
                return p.options || {};
            }
        }
    }
    catch {
        // Fallback to environment variables when configModule is unavailable
    }
    return {};
}
function resolveAdminMfaOptions(req) {
    const raw = findPluginOptions(req);
    const encryption_key = raw.encryption_key ||
        process.env.AUTH_MFA_ENCRYPTION_KEY ||
        "";
    return {
        encryption_key,
        issuer: typeof raw.issuer === "string" && raw.issuer.trim()
            ? raw.issuer.trim()
            : process.env.AUTH_MFA_ISSUER || DEFAULT_OPTIONS.issuer,
        mandatory: typeof raw.mandatory === "boolean"
            ? raw.mandatory
            : process.env.AUTH_MFA_MANDATORY !== undefined
                ? process.env.AUTH_MFA_MANDATORY !== "false"
                : DEFAULT_OPTIONS.mandatory,
        challenge_ttl_seconds: Number(raw.challenge_ttl_seconds) || DEFAULT_OPTIONS.challenge_ttl_seconds,
        session_ttl_seconds: Number(raw.session_ttl_seconds) || DEFAULT_OPTIONS.session_ttl_seconds,
        max_attempts: Number(raw.max_attempts) || DEFAULT_OPTIONS.max_attempts,
        lockout_seconds: Number(raw.lockout_seconds) || DEFAULT_OPTIONS.lockout_seconds,
        recovery_code_count: Number(raw.recovery_code_count) || DEFAULT_OPTIONS.recovery_code_count,
        disable_policy: raw.disable_policy === "session" ? "session" : DEFAULT_OPTIONS.disable_policy,
        exempt_api_keys: typeof raw.exempt_api_keys === "boolean"
            ? raw.exempt_api_keys
            : DEFAULT_OPTIONS.exempt_api_keys,
        digits: Number(raw.digits) || DEFAULT_OPTIONS.digits,
        period: Number(raw.period) || DEFAULT_OPTIONS.period,
    };
}
/**
 * Computes a deterministic SHA-256 hash tying MFA verification strictly to
 * the caller's current login session or Bearer JWT token.
 */
function resolveSessionTokenHash(req) {
    const authHeader = req.headers["authorization"];
    if (typeof authHeader === "string" && authHeader.toLowerCase().startsWith("bearer ")) {
        const token = authHeader.slice(7).trim();
        if (token) {
            return (0, crypto_1.sha256Hex)(`bearer:${token}`);
        }
    }
    const anyReq = req;
    const sessionId = anyReq.sessionID || anyReq.session?.id;
    if (typeof sessionId === "string" && sessionId.trim()) {
        return (0, crypto_1.sha256Hex)(`sid:${sessionId.trim()}`);
    }
    const cookieHeader = req.headers["cookie"];
    if (typeof cookieHeader === "string") {
        const match = cookieHeader.match(/(?:^|;\s*)connect\.sid=([^;]+)/);
        if (match?.[1]) {
            return (0, crypto_1.sha256Hex)(`cookie:${decodeURIComponent(match[1])}`);
        }
    }
    const actorId = anyReq.auth_context?.actor_id || "unknown";
    return (0, crypto_1.sha256Hex)(`fallback:${actorId}`);
}
function resolveRequestMeta(req) {
    const forwarded = req.headers["x-forwarded-for"];
    const ip = typeof forwarded === "string" && forwarded.trim()
        ? forwarded.split(",")[0].trim()
        : req.ip || req.socket?.remoteAddress || null;
    const user_agent = typeof req.headers["user-agent"] === "string"
        ? req.headers["user-agent"].slice(0, 512)
        : null;
    return { ip, user_agent };
}
