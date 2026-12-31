/**
 * Encodes raw bytes to RFC 4648 Base32 (without padding).
 */
export declare function encodeBase32(buffer: Buffer): string;
/**
 * Decodes an RFC 4648 Base32 string (ignoring spaces, dashes, and padding).
 */
export declare function decodeBase32(input: string): Buffer;
/**
 * Generates a cryptographically strong Base32 TOTP secret (default 160-bit / 20 bytes).
 */
export declare function generateTotpSecret(byteLength?: number): string;
export interface BuildOtpAuthUrlParams {
    secret: string;
    accountName: string;
    issuer: string;
    digits?: number;
    period?: number;
}
/**
 * Builds an otpauth:// URI compatible with Google Authenticator, Authy, 1Password, and Microsoft Authenticator.
 */
export declare function buildOtpAuthUrl({ secret, accountName, issuer, digits, period, }: BuildOtpAuthUrlParams): string;
/**
 * Computes an RFC 6238 TOTP code (HMAC-SHA1) for a specific time step counter.
 */
export declare function generateTotpCode(secret: string, step: number, digits?: number): string;
export interface VerifyTotpOptions {
    window?: number;
    lastUsedStep?: number | null;
    period?: number;
    digits?: number;
    nowMs?: number;
}
export interface VerifyTotpResult {
    valid: boolean;
    matchedStep?: number;
    replayed?: boolean;
}
/**
 * Verifies a user-provided TOTP code with configurable clock-skew window and
 * strict single-use replay protection (rejects matchedStep <= lastUsedStep).
 */
export declare function verifyTotpCode(secret: string, code: string, opts?: VerifyTotpOptions): VerifyTotpResult;
