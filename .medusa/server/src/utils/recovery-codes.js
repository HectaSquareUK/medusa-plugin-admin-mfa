"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.generateRecoveryCodes = generateRecoveryCodes;
exports.normalizeRecoveryCode = normalizeRecoveryCode;
exports.hashRecoveryCode = hashRecoveryCode;
exports.verifyRecoveryCode = verifyRecoveryCode;
const crypto_1 = __importDefault(require("crypto"));
const crypto_2 = require("./crypto");
// Excludes visually ambiguous characters (0, O, 1, I, L)
const RECOVERY_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
const SCRYPT_KEYLEN = 64;
/**
 * Generates human-friendly CSPRNG backup recovery codes formatted as XXXX-XXXX-XX.
 */
function generateRecoveryCodes(count = 10) {
    const codes = [];
    const seen = new Set();
    while (codes.length < count) {
        const bytes = crypto_1.default.randomBytes(10);
        let raw = "";
        for (let i = 0; i < 10; i++) {
            raw += RECOVERY_ALPHABET[bytes[i] % RECOVERY_ALPHABET.length];
        }
        const formatted = `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 10)}`;
        if (!seen.has(formatted)) {
            seen.add(formatted);
            codes.push(formatted);
        }
    }
    return codes;
}
function normalizeRecoveryCode(code) {
    return String(code || "")
        .toUpperCase()
        .replace(/[^A-Z0-9]/g, "");
}
function hashRecoveryCode(code, salt) {
    const effectiveSalt = salt || crypto_1.default.randomBytes(16).toString("hex");
    const normalized = normalizeRecoveryCode(code);
    const derived = crypto_1.default
        .scryptSync(normalized, effectiveSalt, SCRYPT_KEYLEN)
        .toString("hex");
    return { code_hash: derived, salt: effectiveSalt };
}
function verifyRecoveryCode(code, salt, expectedHash) {
    const normalized = normalizeRecoveryCode(code);
    if (normalized.length < 6) {
        return false;
    }
    const { code_hash } = hashRecoveryCode(normalized, salt);
    return (0, crypto_2.safeEqual)(code_hash, expectedHash);
}
