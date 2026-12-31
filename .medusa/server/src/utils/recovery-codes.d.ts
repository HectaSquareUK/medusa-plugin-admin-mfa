/**
 * Generates human-friendly CSPRNG backup recovery codes formatted as XXXX-XXXX-XX.
 */
export declare function generateRecoveryCodes(count?: number): string[];
export declare function normalizeRecoveryCode(code: string): string;
export declare function hashRecoveryCode(code: string, salt?: string): {
    code_hash: string;
    salt: string;
};
export declare function verifyRecoveryCode(code: string, salt: string, expectedHash: string): boolean;
