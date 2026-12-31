import assert from "node:assert/strict"
import crypto from "node:crypto"
import test from "node:test"
import {
  decryptSecret,
  deriveKey,
  encryptSecret,
} from "../.medusa/server/src/utils/crypto.js"
import {
  generateRecoveryCodes,
  hashRecoveryCode,
  verifyRecoveryCode,
} from "../.medusa/server/src/utils/recovery-codes.js"
import {
  buildOtpAuthUrl,
  decodeBase32,
  encodeBase32,
  generateTotpCode,
  generateTotpSecret,
  verifyTotpCode,
} from "../.medusa/server/src/utils/totp.js"

const TEST_KEY = crypto.randomBytes(32).toString("hex")

test("AES-256-GCM encrypt/decrypt round-trip", () => {
  const secret = generateTotpSecret(20)
  const encrypted = encryptSecret(secret, TEST_KEY)
  assert.notEqual(encrypted.encrypted_secret, secret)
  const decrypted = decryptSecret(encrypted, TEST_KEY)
  assert.equal(decrypted, secret)
})

test("AES-256-GCM rejects tampered auth tag", () => {
  const secret = generateTotpSecret(20)
  const encrypted = encryptSecret(secret, TEST_KEY)
  const badTag = Buffer.from(encrypted.auth_tag, "base64")
  badTag[0] ^= 0xff
  assert.throws(() =>
    decryptSecret({ ...encrypted, auth_tag: badTag.toString("base64") }, TEST_KEY)
  )
})

test("deriveKey rejects missing or short encryption keys", () => {
  assert.throws(() => deriveKey(""))
  assert.throws(() => deriveKey("too-short"))
})

test("Base32 encode/decode round-trip", () => {
  const raw = crypto.randomBytes(20)
  const encoded = encodeBase32(raw)
  const decoded = decodeBase32(encoded)
  assert.deepEqual(decoded, raw)
})

test("RFC 6238 TOTP generation, clock skew window, and replay rejection", () => {
  const secret = generateTotpSecret(20)
  const nowMs = 1700000000 * 1000
  const currentStep = Math.floor(nowMs / 1000 / 30)
  const codeNow = generateTotpCode(secret, currentStep, 6)
  const codePrev = generateTotpCode(secret, currentStep - 1, 6)
  const codeOld = generateTotpCode(secret, currentStep - 3, 6)

  const url = buildOtpAuthUrl({
    secret,
    accountName: "admin@hectastation.com",
    issuer: "HectaStation",
  })
  assert.ok(url.startsWith("otpauth://totp/HectaStation:"))

  const ok = verifyTotpCode(secret, codeNow, { nowMs, window: 1 })
  assert.equal(ok.valid, true)
  assert.equal(ok.matchedStep, currentStep)

  const okSkew = verifyTotpCode(secret, codePrev, { nowMs, window: 1 })
  assert.equal(okSkew.valid, true)
  assert.equal(okSkew.matchedStep, currentStep - 1)

  const replay = verifyTotpCode(secret, codeNow, {
    nowMs,
    window: 1,
    lastUsedStep: currentStep,
  })
  assert.equal(replay.valid, false)
  assert.equal(replay.replayed, true)

  const tooOld = verifyTotpCode(secret, codeOld, { nowMs, window: 1 })
  assert.equal(tooOld.valid, false)

  const badFormat = verifyTotpCode(secret, "abcdef", { nowMs, window: 1 })
  assert.equal(badFormat.valid, false)
})

test("Recovery code generation, scrypt hashing, and verification", () => {
  const codes = generateRecoveryCodes(10)
  assert.equal(codes.length, 10)
  assert.equal(new Set(codes).size, 10)
  assert.match(codes[0], /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{2}$/)

  const { code_hash, salt } = hashRecoveryCode(codes[0])
  assert.equal(verifyRecoveryCode(codes[0], salt, code_hash), true)
  assert.equal(
    verifyRecoveryCode(codes[0].toLowerCase().replace(/-/g, ""), salt, code_hash),
    true
  )
  assert.equal(verifyRecoveryCode(codes[1], salt, code_hash), false)
})
