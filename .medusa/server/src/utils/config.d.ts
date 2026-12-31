import { MedusaRequest } from "@medusajs/framework/http";
export interface AdminMfaOptions {
    encryption_key: string;
    issuer: string;
    mandatory: boolean;
    challenge_ttl_seconds: number;
    session_ttl_seconds: number;
    max_attempts: number;
    lockout_seconds: number;
    recovery_code_count: number;
    disable_policy: "session" | "challenge";
    exempt_api_keys: boolean;
    digits: number;
    period: number;
}
export declare function resolveAdminMfaOptions(req: MedusaRequest): AdminMfaOptions;
/**
 * Computes a deterministic SHA-256 hash tying MFA verification strictly to
 * the caller's current login session or Bearer JWT token.
 */
export declare function resolveSessionTokenHash(req: MedusaRequest): string;
export interface RequestMeta {
    ip: string | null;
    user_agent: string | null;
}
export declare function resolveRequestMeta(req: MedusaRequest): RequestMeta;
