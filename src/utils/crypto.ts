import crypto from "crypto"

const MIN_KEY_LENGTH = 32
const IV_BYTES = 12
const AUTH_TAG_BYTES = 16

export interface EncryptedPayload {
  encrypted_secret: string
  iv: string
  auth_tag: string
}

/**
 * Derives a 32-byte AES-256 key from the configured MFA encryption key.
 * Throws if the key is missing or shorter than 32 characters.
 */
export function deriveKey(encryptionKey: string): Buffer {
  if (!encryptionKey || typeof encryptionKey !== "string") {
    throw new Error("AUTH_MFA_ENCRYPTION_KEY is required to use MFA methods.")
  }
  const trimmed = encryptionKey.trim()
  if (trimmed.length < MIN_KEY_LENGTH) {
    throw new Error(
      `AUTH_MFA_ENCRYPTION_KEY must be at least ${MIN_KEY_LENGTH} characters long.`
    )
  }
  return crypto.createHash("sha256").update(trimmed, "utf8").digest()
}

/**
 * Encrypts a plaintext TOTP secret using AES-256-GCM with a random 12-byte IV.
 */
export function encryptSecret(
  plaintext: string,
  encryptionKey: string
): EncryptedPayload {
  const key = deriveKey(encryptionKey)
  const iv = crypto.randomBytes(IV_BYTES)
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv, {
    authTagLength: AUTH_TAG_BYTES,
  })
  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ])
  const authTag = cipher.getAuthTag()
  return {
    encrypted_secret: encrypted.toString("base64"),
    iv: iv.toString("base64"),
    auth_tag: authTag.toString("base64"),
  }
}

/**
 * Decrypts an AES-256-GCM encrypted TOTP secret and verifies its auth tag.
 */
export function decryptSecret(
  payload: EncryptedPayload,
  encryptionKey: string
): string {
  const key = deriveKey(encryptionKey)
  const iv = Buffer.from(payload.iv, "base64")
  const authTag = Buffer.from(payload.auth_tag, "base64")
  const ciphertext = Buffer.from(payload.encrypted_secret, "base64")

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv, {
    authTagLength: AUTH_TAG_BYTES,
  })
  decipher.setAuthTag(authTag)
  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ])
  return decrypted.toString("utf8")
}

export function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex")
}

export function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(String(a), "utf8")
  const bufB = Buffer.from(String(b), "utf8")
  if (bufA.length !== bufB.length) {
    return false
  }
  return crypto.timingSafeEqual(bufA, bufB)
}

export function randomId(prefix: string, byteLength = 12): string {
  return `${prefix}_${crypto.randomBytes(byteLength).toString("hex")}`
}
