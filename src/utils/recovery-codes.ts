import crypto from "crypto"
import { safeEqual } from "./crypto"

// Excludes visually ambiguous characters (0, O, 1, I, L)
const RECOVERY_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
const SCRYPT_KEYLEN = 64

/**
 * Generates human-friendly CSPRNG backup recovery codes formatted as XXXX-XXXX-XX.
 */
export function generateRecoveryCodes(count = 10): string[] {
  const codes: string[] = []
  const seen = new Set<string>()

  while (codes.length < count) {
    const bytes = crypto.randomBytes(10)
    let raw = ""
    for (let i = 0; i < 10; i++) {
      raw += RECOVERY_ALPHABET[bytes[i] % RECOVERY_ALPHABET.length]
    }
    const formatted = `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 10)}`
    if (!seen.has(formatted)) {
      seen.add(formatted)
      codes.push(formatted)
    }
  }

  return codes
}

export function normalizeRecoveryCode(code: string): string {
  return String(code || "")
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "")
}

export function hashRecoveryCode(
  code: string,
  salt?: string
): { code_hash: string; salt: string } {
  const effectiveSalt = salt || crypto.randomBytes(16).toString("hex")
  const normalized = normalizeRecoveryCode(code)
  const derived = crypto
    .scryptSync(normalized, effectiveSalt, SCRYPT_KEYLEN)
    .toString("hex")
  return { code_hash: derived, salt: effectiveSalt }
}

export function verifyRecoveryCode(
  code: string,
  salt: string,
  expectedHash: string
): boolean {
  const normalized = normalizeRecoveryCode(code)
  if (normalized.length < 6) {
    return false
  }
  const { code_hash } = hashRecoveryCode(normalized, salt)
  return safeEqual(code_hash, expectedHash)
}
