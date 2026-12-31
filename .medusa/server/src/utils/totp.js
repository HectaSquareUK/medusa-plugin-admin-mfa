"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.encodeBase32 = encodeBase32;
exports.decodeBase32 = decodeBase32;
exports.generateTotpSecret = generateTotpSecret;
exports.buildOtpAuthUrl = buildOtpAuthUrl;
exports.generateTotpCode = generateTotpCode;
exports.verifyTotpCode = verifyTotpCode;
const crypto_1 = __importDefault(require("crypto"));
const crypto_2 = require("./crypto");
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/**
 * Encodes raw bytes to RFC 4648 Base32 (without padding).
 */
function encodeBase32(buffer) {
    let bits = 0;
    let value = 0;
    let output = "";
    for (let i = 0; i < buffer.length; i++) {
        value = (value << 8) | buffer[i];
        bits += 8;
        while (bits >= 5) {
            output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    if (bits > 0) {
        output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
    }
    return output;
}
/**
 * Decodes an RFC 4648 Base32 string (ignoring spaces, dashes, and padding).
 */
function decodeBase32(input) {
    const cleaned = String(input || "")
        .toUpperCase()
        .replace(/[\s\-=]/g, "");
    let bits = 0;
    let value = 0;
    const bytes = [];
    for (let i = 0; i < cleaned.length; i++) {
        const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
        if (idx === -1) {
            throw new Error(`Invalid Base32 character: "${cleaned[i]}"`);
        }
        value = (value << 5) | idx;
        bits += 5;
        if (bits >= 8) {
            bytes.push((value >>> (bits - 8)) & 0xff);
            bits -= 8;
        }
    }
    return Buffer.from(bytes);
}
/**
 * Generates a cryptographically strong Base32 TOTP secret (default 160-bit / 20 bytes).
 */
function generateTotpSecret(byteLength = 20) {
    return encodeBase32(crypto_1.default.randomBytes(byteLength));
}
/**
 * Builds an otpauth:// URI compatible with Google Authenticator, Authy, 1Password, and Microsoft Authenticator.
 */
function buildOtpAuthUrl({ secret, accountName, issuer, digits = 6, period = 30, }) {
    const encodedIssuer = encodeURIComponent(issuer);
    const encodedAccount = encodeURIComponent(accountName);
    return `otpauth://totp/${encodedIssuer}:${encodedAccount}?secret=${secret}&issuer=${encodedIssuer}&algorithm=SHA1&digits=${digits}&period=${period}`;
}
/**
 * Computes an RFC 6238 TOTP code (HMAC-SHA1) for a specific time step counter.
 */
function generateTotpCode(secret, step, digits = 6) {
    const key = decodeBase32(secret);
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(step)), 0);
    const hmac = crypto_1.default.createHmac("sha1", key).update(counter).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary = ((hmac[offset] & 0x7f) << 24) |
        ((hmac[offset + 1] & 0xff) << 16) |
        ((hmac[offset + 2] & 0xff) << 8) |
        (hmac[offset + 3] & 0xff);
    const mod = 10 ** digits;
    return String(binary % mod).padStart(digits, "0");
}
/**
 * Verifies a user-provided TOTP code with configurable clock-skew window and
 * strict single-use replay protection (rejects matchedStep <= lastUsedStep).
 */
function verifyTotpCode(secret, code, opts = {}) {
    const digits = opts.digits ?? 6;
    const period = opts.period ?? 30;
    const window = opts.window ?? 1;
    const nowMs = opts.nowMs ?? Date.now();
    const lastUsedStep = opts.lastUsedStep !== undefined && opts.lastUsedStep !== null
        ? Number(opts.lastUsedStep)
        : null;
    const normalized = String(code || "").replace(/\s+/g, "");
    if (!new RegExp(`^\\d{${digits}}$`).test(normalized)) {
        return { valid: false };
    }
    const currentStep = Math.floor(nowMs / 1000 / period);
    let matchedStep;
    for (let delta = -window; delta <= window; delta++) {
        const candidateStep = currentStep + delta;
        if (candidateStep < 0)
            continue;
        const expected = generateTotpCode(secret, candidateStep, digits);
        if ((0, crypto_2.safeEqual)(expected, normalized)) {
            matchedStep = candidateStep;
            break;
        }
    }
    if (matchedStep === undefined) {
        return { valid: false };
    }
    if (lastUsedStep !== null && matchedStep <= lastUsedStep) {
        return { valid: false, matchedStep, replayed: true };
    }
    return { valid: true, matchedStep };
}
