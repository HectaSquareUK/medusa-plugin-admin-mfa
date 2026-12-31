"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.deriveKey = deriveKey;
exports.encryptSecret = encryptSecret;
exports.decryptSecret = decryptSecret;
exports.sha256Hex = sha256Hex;
exports.safeEqual = safeEqual;
exports.randomId = randomId;
const crypto_1 = __importDefault(require("crypto"));
const MIN_KEY_LENGTH = 32;
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;
/**
 * Derives a 32-byte AES-256 key from the configured MFA encryption key.
 * Throws if the key is missing or shorter than 32 characters.
 */
function deriveKey(encryptionKey) {
    if (!encryptionKey || typeof encryptionKey !== "string") {
        throw new Error("AUTH_MFA_ENCRYPTION_KEY is required to use MFA methods.");
    }
    const trimmed = encryptionKey.trim();
    if (trimmed.length < MIN_KEY_LENGTH) {
        throw new Error(`AUTH_MFA_ENCRYPTION_KEY must be at least ${MIN_KEY_LENGTH} characters long.`);
    }
    return crypto_1.default.createHash("sha256").update(trimmed, "utf8").digest();
}
/**
 * Encrypts a plaintext TOTP secret using AES-256-GCM with a random 12-byte IV.
 */
function encryptSecret(plaintext, encryptionKey) {
    const key = deriveKey(encryptionKey);
    const iv = crypto_1.default.randomBytes(IV_BYTES);
    const cipher = crypto_1.default.createCipheriv("aes-256-gcm", key, iv, {
        authTagLength: AUTH_TAG_BYTES,
    });
    const encrypted = Buffer.concat([
        cipher.update(plaintext, "utf8"),
        cipher.final(),
    ]);
    const authTag = cipher.getAuthTag();
    return {
        encrypted_secret: encrypted.toString("base64"),
        iv: iv.toString("base64"),
        auth_tag: authTag.toString("base64"),
    };
}
/**
 * Decrypts an AES-256-GCM encrypted TOTP secret and verifies its auth tag.
 */
function decryptSecret(payload, encryptionKey) {
    const key = deriveKey(encryptionKey);
    const iv = Buffer.from(payload.iv, "base64");
    const authTag = Buffer.from(payload.auth_tag, "base64");
    const ciphertext = Buffer.from(payload.encrypted_secret, "base64");
    const decipher = crypto_1.default.createDecipheriv("aes-256-gcm", key, iv, {
        authTagLength: AUTH_TAG_BYTES,
    });
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([
        decipher.update(ciphertext),
        decipher.final(),
    ]);
    return decrypted.toString("utf8");
}
function sha256Hex(value) {
    return crypto_1.default.createHash("sha256").update(value, "utf8").digest("hex");
}
function safeEqual(a, b) {
    const bufA = Buffer.from(String(a), "utf8");
    const bufB = Buffer.from(String(b), "utf8");
    if (bufA.length !== bufB.length) {
        return false;
    }
    return crypto_1.default.timingSafeEqual(bufA, bufB);
}
function randomId(prefix, byteLength = 12) {
    return `${prefix}_${crypto_1.default.randomBytes(byteLength).toString("hex")}`;
}
