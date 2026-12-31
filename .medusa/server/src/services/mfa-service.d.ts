import { AdminMfaOptions, RequestMeta } from "../utils/config";
export declare class MfaError extends Error {
    status: number;
    code: string;
    extra?: Record<string, any>;
    constructor(status: number, code: string, message: string, extra?: Record<string, any>);
}
export interface PublicMfaFactor {
    id: string;
    provider: string;
    status: string;
    created_at: string;
    updated_at: string;
}
export interface MfaChallengeDTO {
    id: string;
    methods: string[];
    expires_at: string;
}
export interface MfaStatusDTO {
    mandatory: boolean;
    enrolled: boolean;
    verified: boolean;
    expires_at: string | null;
    locked_until: string | null;
    failed_attempts: number;
    max_attempts: number;
    remaining_recovery_codes: number;
    active_challenge: MfaChallengeDTO | null;
    issuer: string;
    email: string | null;
}
export declare class AdminMfaService {
    private pg;
    constructor(pg: any);
    private ready;
    logAudit(params: {
        user_id: string;
        actor_id?: string | null;
        event: string;
        reqMeta?: RequestMeta;
        metadata?: Record<string, any>;
    }): Promise<void>;
    listFactors(userId: string): Promise<PublicMfaFactor[]>;
    private getEnabledFactor;
    private getLockout;
    private assertNotLockedOut;
    private recordFailedAttempt;
    private resetLockout;
    private createVerifiedSession;
    private replaceRecoveryCodes;
    private countRemainingRecoveryCodes;
    isSessionVerified(userId: string, sessionHash: string): Promise<{
        verified: boolean;
        expires_at: string | null;
    }>;
    startTotpEnrollment(userId: string, accountName: string, opts: AdminMfaOptions): Promise<{
        factor: PublicMfaFactor;
        secret: string;
        otpauth_url: string;
    }>;
    verifyEnrollment(userId: string, factorId: string, code: string, sessionHash: string, reqMeta: RequestMeta, opts: AdminMfaOptions): Promise<{
        factor: PublicMfaFactor;
        recovery_codes: string[];
        expires_at: string;
    }>;
    createOrReuseChallenge(userId: string, sessionHash: string, opts: AdminMfaOptions): Promise<MfaChallengeDTO>;
    verifyChallenge(userId: string, challengeId: string, method: "totp" | "recovery_code", code: string, sessionHash: string, reqMeta: RequestMeta, opts: AdminMfaOptions): Promise<{
        verified: true;
        expires_at: string;
        remaining_recovery_codes: number;
    }>;
    private verifyLiveTotpForUser;
    regenerateRecoveryCodes(userId: string, currentTotpCode: string, reqMeta: RequestMeta, opts: AdminMfaOptions): Promise<string[]>;
    disableFactor(userId: string, factorId: string, payload: {
        method?: "totp" | "recovery_code";
        code?: string;
    }, reqMeta: RequestMeta, opts: AdminMfaOptions): Promise<{
        deleted: true;
        id: string;
    }>;
    adminResetUserMfa(callerUserId: string, targetUserId: string, callerTotpCode: string, reason: string, reqMeta: RequestMeta, opts: AdminMfaOptions): Promise<{
        reset: true;
        target_user_id: string;
    }>;
    getStatus(userId: string, sessionHash: string, email: string | null, opts: AdminMfaOptions): Promise<MfaStatusDTO>;
    listAuditLogs(limit?: number, offset?: number): Promise<{
        logs: any[];
        count: number;
    }>;
}
