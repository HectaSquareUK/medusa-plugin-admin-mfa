export interface EncryptedPayload {
    encrypted_secret: string;
    iv: string;
    auth_tag: string;
}
/**
 * Derives a 32-byte AES-256 key from the configured MFA encryption key.
 * Throws if the key is missing or shorter than 32 characters.
 */
export declare function deriveKey(encryptionKey: string): Buffer;
/**
 * Encrypts a plaintext TOTP secret using AES-256-GCM with a random 12-byte IV.
 */
export declare function encryptSecret(plaintext: string, encryptionKey: string): EncryptedPayload;
/**
 * Decrypts an AES-256-GCM encrypted TOTP secret and verifies its auth tag.
 */
export declare function decryptSecret(payload: EncryptedPayload, encryptionKey: string): string;
export declare function sha256Hex(value: string): string;
export declare function safeEqual(a: string, b: string): boolean;
export declare function randomId(prefix: string, byteLength?: number): string;
