import { defineRouteConfig } from "@medusajs/admin-sdk"
import { ShieldCheck } from "@medusajs/icons"
import {
  Badge,
  Button,
  Checkbox,
  Container,
  Heading,
  Input,
  Label,
  Table,
  Text,
} from "@medusajs/ui"
import QRCode from "qrcode"
import React, { useCallback, useEffect, useState } from "react"

interface MfaChallenge {
  id: string
  methods: string[]
  expires_at: string
}

interface MfaStatus {
  mandatory: boolean
  enrolled: boolean
  verified: boolean
  expires_at: string | null
  locked_until: string | null
  failed_attempts: number
  max_attempts: number
  remaining_recovery_codes: number
  active_challenge: MfaChallenge | null
  issuer: string
  email: string | null
}

interface AuditLogEntry {
  id: string
  user_id: string
  actor_id: string | null
  event: string
  ip: string | null
  metadata: Record<string, any>
  created_at: string
}

const SecurityMfaPage = () => {
  const [status, setStatus] = useState<MfaStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  // Enrollment state
  const [pendingFactorId, setPendingFactorId] = useState<string | null>(null)
  const [enrollSecret, setEnrollSecret] = useState<string | null>(null)
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null)
  const [enrollCode, setEnrollCode] = useState("")

  // Recovery codes (shown once after enroll or regenerate)
  const [oneTimeCodes, setOneTimeCodes] = useState<string[] | null>(null)
  const [codesSavedAck, setCodesSavedAck] = useState(false)

  // Challenge verify state
  const [verifyMethod, setVerifyMethod] = useState<"totp" | "recovery_code">(
    "totp"
  )
  const [verifyCode, setVerifyCode] = useState("")

  // Regenerate recovery codes state
  const [regenCode, setRegenCode] = useState("")

  // Audit logs
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([])

  const loadAuditLogs = useCallback(async () => {
    try {
      const res = await fetch("/admin/mfa/audit?limit=25", {
        credentials: "include",
      })
      if (!res.ok) return
      const data = await res.json()
      setAuditLogs(data.logs || [])
    } catch {
      // Ignore audit load errors for non-verified sessions
    }
  }, [])

  const loadStatus = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await fetch("/admin/mfa/status", { credentials: "include" })
      const data = await res.json()
      if (!res.ok) {
        setError(data?.message || "Failed to load MFA status.")
        return
      }
      setStatus(data)
      if (data.verified) {
        loadAuditLogs()
      }
    } catch (e: any) {
      setError(e?.message || "Network error loading MFA status.")
    } finally {
      setLoading(false)
    }
  }, [loadAuditLogs])

  useEffect(() => {
    loadStatus()
  }, [loadStatus])

  const startEnrollment = useCallback(async () => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      const res = await fetch("/auth/mfa/factors", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider: "totp" }),
      })
      const data = await res.json()
      if (!res.ok) {
        setError(data?.message || "Unable to start 2FA enrollment.")
        return
      }
      setPendingFactorId(data.factor?.id || null)
      setEnrollSecret(data.secret || null)
      if (data.otpauth_url) {
        const url = await QRCode.toDataURL(data.otpauth_url, {
          width: 220,
          margin: 2,
        })
        setQrDataUrl(url)
      }
    } catch (e: any) {
      setError(e?.message || "Failed to start enrollment.")
    } finally {
      setBusy(false)
    }
  }, [])

  useEffect(() => {
    if (
      status &&
      !status.enrolled &&
      !pendingFactorId &&
      !oneTimeCodes &&
      !loading
    ) {
      startEnrollment()
    }
  }, [status, pendingFactorId, oneTimeCodes, loading, startEnrollment])

  const handleConfirmEnrollment = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!pendingFactorId) return
    setBusy(true)
    setError(null)
    try {
      const res = await fetch(`/auth/mfa/factors/${pendingFactorId}/verify`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: enrollCode.trim() }),
      })
      const data = await res.json()
      if (!res.ok) {
        setError(data?.message || "Invalid verification code.")
        return
      }
      setOneTimeCodes(data.recovery_codes || [])
      setCodesSavedAck(false)
      setPendingFactorId(null)
      setEnrollSecret(null)
      setQrDataUrl(null)
      setEnrollCode("")
      setNotice("Two-factor authentication enabled. Save your recovery codes below.")
      await loadStatus()
    } catch (e: any) {
      setError(e?.message || "Verification failed.")
    } finally {
      setBusy(false)
    }
  }

  const handleVerifyChallenge = async (e: React.FormEvent) => {
    e.preventDefault()
    const challengeId = status?.active_challenge?.id
    if (!challengeId) {
      await loadStatus()
      return
    }
    setBusy(true)
    setError(null)
    try {
      const res = await fetch(`/auth/mfa/challenges/${challengeId}/verify`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          method: verifyMethod,
          code: verifyCode.trim(),
        }),
      })
      const data = await res.json()
      if (!res.ok) {
        setError(data?.message || "Verification failed.")
        await loadStatus()
        return
      }
      setVerifyCode("")
      setNotice("Session verified. Redirecting to dashboard...")
      await loadStatus()
      window.location.assign("/app/orders")
    } catch (e: any) {
      setError(e?.message || "Verification failed.")
    } finally {
      setBusy(false)
    }
  }

  const handleRegenerateCodes = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      const res = await fetch("/auth/mfa/recovery-codes", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: regenCode.trim() }),
      })
      const data = await res.json()
      if (!res.ok) {
        setError(data?.message || "Unable to regenerate recovery codes.")
        return
      }
      setOneTimeCodes(data.recovery_codes || [])
      setCodesSavedAck(false)
      setRegenCode("")
      setNotice(
        "New recovery codes generated. Previous unused codes are now invalidated."
      )
      await loadStatus()
    } catch (e: any) {
      setError(e?.message || "Failed to regenerate recovery codes.")
    } finally {
      setBusy(false)
    }
  }

  const handleCopyCodes = async () => {
    if (!oneTimeCodes) return
    await navigator.clipboard.writeText(oneTimeCodes.join("\n"))
    setNotice("Recovery codes copied to clipboard.")
  }

  const handleDownloadCodes = () => {
    if (!oneTimeCodes) return
    const content = [
      `${status?.issuer || "HectaStation"} Admin MFA Recovery Codes`,
      `Account: ${status?.email || "admin"}`,
      `Generated: ${new Date().toISOString()}`,
      "",
      "Each code can be used ONCE if you lose access to your authenticator app.",
      "Store this file in a password manager or secure offline vault.",
      "",
      ...oneTimeCodes,
    ].join("\n")
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" })
    const url = URL.createObjectURL(blob)
    const a = document.createElement("a")
    a.href = url
    a.download = "hectastation-mfa-recovery-codes.txt"
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleSignOut = async () => {
    await fetch("/auth/session", { method: "DELETE", credentials: "include" })
    window.location.assign("/app/login")
  }

  if (loading && !status) {
    return (
      <div className="fixed inset-0 z-50 bg-ui-bg-subtle overflow-y-auto flex items-center justify-center p-4">
        <Container className="p-8 w-full max-w-2xl shadow-elevation-card-rest">
          <Text className="text-ui-fg-subtle">Loading security status...</Text>
        </Container>
      </div>
    )
  }

  // State 2: One-time recovery codes display
  if (oneTimeCodes && oneTimeCodes.length > 0) {
    return (
      <div className="fixed inset-0 z-50 bg-ui-bg-subtle overflow-y-auto flex items-center justify-center p-4">
      <Container className="p-8 w-full max-w-2xl shadow-elevation-card-rest space-y-6">
        <div className="space-y-2">
          <Badge color="green">2FA Active</Badge>
          <Heading level="h1">Save Your Recovery Codes</Heading>
          <Text className="text-ui-fg-subtle">
            These {oneTimeCodes.length} single-use codes will only be shown once.
            Save them securely in case you lose access to your authenticator app.
          </Text>
        </div>

        {notice && (
          <div className="rounded-md border border-ui-border-base bg-ui-bg-subtle p-3">
            <Text size="small">{notice}</Text>
          </div>
        )}

        <div className="grid grid-cols-2 gap-3 rounded-lg border border-ui-border-base bg-ui-bg-subtle p-4 font-mono text-sm">
          {oneTimeCodes.map((c) => (
            <div
              key={c}
              className="rounded border border-ui-border-base bg-ui-bg-base px-3 py-2 text-center select-all"
            >
              {c}
            </div>
          ))}
        </div>

        <div className="flex flex-wrap gap-3">
          <Button variant="secondary" onClick={handleCopyCodes}>
            Copy All Codes
          </Button>
          <Button variant="secondary" onClick={handleDownloadCodes}>
            Download .txt
          </Button>
        </div>

        <div className="flex items-center gap-3 pt-2">
          <Checkbox
            id="mfa-ack"
            checked={codesSavedAck}
            onCheckedChange={(v) => setCodesSavedAck(Boolean(v))}
          />
          <Label htmlFor="mfa-ack">
            I have saved these recovery codes in a safe place.
          </Label>
        </div>

        <Button
          disabled={!codesSavedAck}
          onClick={() => {
            setOneTimeCodes(null)
            window.location.assign("/app/orders")
          }}
        >
          Continue to Dashboard
        </Button>
      </Container>
      </div>
    )
  }

  // State 1: Mandatory Enrollment (QR + secret + 6-digit verify)
  if (status && !status.enrolled) {
    return (
      <div className="fixed inset-0 z-50 bg-ui-bg-subtle overflow-y-auto flex items-center justify-center p-4">
      <Container className="p-8 w-full max-w-2xl shadow-elevation-card-rest space-y-6">
        <div className="space-y-2">
          <Badge color="orange">Required</Badge>
          <Heading level="h1">Set Up Two-Factor Authentication</Heading>
          <Text className="text-ui-fg-subtle">
            For Amazon SP-API security compliance, every admin account must use a
            TOTP authenticator app (Google Authenticator, Authy, 1Password, or
            Microsoft Authenticator).
          </Text>
        </div>

        {error && (
          <div className="rounded-md border border-ui-border-error bg-ui-bg-subtle p-3">
            <Text size="small" className="text-ui-fg-error">
              {error}
            </Text>
          </div>
        )}

        <div className="flex flex-col sm:flex-row gap-6 items-start rounded-lg border border-ui-border-base p-5">
          <div className="shrink-0 bg-white p-2 rounded border border-ui-border-base">
            {qrDataUrl ? (
              <img
                src={qrDataUrl}
                alt="TOTP QR Code"
                width={200}
                height={200}
              />
            ) : (
              <div className="w-[200px] h-[200px] flex items-center justify-center">
                <Text size="small" className="text-ui-fg-subtle">
                  Generating QR...
                </Text>
              </div>
            )}
          </div>

          <div className="space-y-3 flex-1">
            <Text weight="plus">1. Scan with your authenticator app</Text>
            <Text size="small" className="text-ui-fg-subtle">
              Can&apos;t scan the QR code? Enter this setup key manually:
            </Text>
            <div className="flex items-center gap-2">
              <code className="rounded border border-ui-border-base bg-ui-bg-subtle px-3 py-2 text-xs font-mono break-all select-all">
                {enrollSecret || "..."}
              </code>
              {enrollSecret && (
                <Button
                  size="small"
                  variant="secondary"
                  onClick={() => navigator.clipboard.writeText(enrollSecret)}
                >
                  Copy
                </Button>
              )}
            </div>
            <Text size="small" className="text-ui-fg-subtle">
              Issuer: <strong>{status.issuer}</strong> • Account:{" "}
              <strong>{status.email || "admin"}</strong>
            </Text>
          </div>
        </div>

        <form onSubmit={handleConfirmEnrollment} className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="enroll-code">
              2. Enter the 6-digit code from your app
            </Label>
            <Input
              id="enroll-code"
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              maxLength={6}
              value={enrollCode}
              onChange={(e) => setEnrollCode(e.target.value.replace(/\D/g, ""))}
              required
            />
          </div>
          <div className="flex items-center gap-3">
            <Button type="submit" isLoading={busy} disabled={enrollCode.length < 6}>
              Verify & Enable 2FA
            </Button>
            <Button type="button" variant="secondary" onClick={handleSignOut}>
              Sign Out
            </Button>
          </div>
        </form>
      </Container>
      </div>
    )
  }

  // State 3: Challenge Verification (enrolled, not yet verified for this session)
  if (status && status.enrolled && !status.verified) {
    const isLocked =
      status.locked_until && new Date(status.locked_until).getTime() > Date.now()
    return (
      <div className="fixed inset-0 z-50 bg-ui-bg-subtle overflow-y-auto flex items-center justify-center p-4">
      <Container className="p-8 w-full max-w-lg shadow-elevation-card-rest space-y-6">
        <div className="space-y-2">
          <Badge color={isLocked ? "red" : "blue"}>
            {isLocked ? "Account Locked" : "Verification Required"}
          </Badge>
          <Heading level="h1">Two-Factor Verification</Heading>
          <Text className="text-ui-fg-subtle">
            {verifyMethod === "totp"
              ? "Enter the 6-digit code from your authenticator app to access the admin dashboard."
              : "Enter one of your unused single-use recovery codes."}
          </Text>
        </div>

        {error && (
          <div className="rounded-md border border-ui-border-error bg-ui-bg-subtle p-3">
            <Text size="small" className="text-ui-fg-error">
              {error}
            </Text>
          </div>
        )}

        {isLocked && status.locked_until && (
          <div className="rounded-md border border-ui-border-error bg-ui-bg-subtle p-3">
            <Text size="small" className="text-ui-fg-error">
              Locked until {new Date(status.locked_until).toLocaleTimeString()} due to
              repeated failed attempts ({status.failed_attempts}/{status.max_attempts}).
            </Text>
          </div>
        )}

        <form onSubmit={handleVerifyChallenge} className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="verify-code">
              {verifyMethod === "totp" ? "6-Digit Code" : "Recovery Code"}
            </Label>
            <Input
              id="verify-code"
              autoComplete="one-time-code"
              inputMode={verifyMethod === "totp" ? "numeric" : "text"}
              placeholder={verifyMethod === "totp" ? "123456" : "XXXX-XXXX-XX"}
              value={verifyCode}
              onChange={(e) => setVerifyCode(e.target.value)}
              disabled={Boolean(isLocked)}
              required
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <Button
              type="submit"
              isLoading={busy}
              disabled={Boolean(isLocked) || verifyCode.trim().length < 6}
            >
              Verify & Enter Dashboard
            </Button>
            <Button
              type="button"
              variant="secondary"
              onClick={() => {
                setVerifyMethod((m) =>
                  m === "totp" ? "recovery_code" : "totp"
                )
                setVerifyCode("")
                setError(null)
              }}
            >
              {verifyMethod === "totp"
                ? "Use a recovery code"
                : "Use authenticator app"}
            </Button>
          </div>
        </form>

        <div className="pt-2 border-t border-ui-border-base flex items-center justify-between">
          <Text size="small" className="text-ui-fg-subtle">
            Remaining recovery codes: {status.remaining_recovery_codes}
          </Text>
          <Button size="small" variant="transparent" onClick={handleSignOut}>
            Sign Out
          </Button>
        </div>
      </Container>
      </div>
    )
  }

  // State 4: Verified Management & Audit Log
  return (
    <div className="flex flex-col gap-6">
      <Container className="p-6 space-y-4">
        <div className="flex items-center justify-between">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Heading level="h1">Security & Two-Factor Authentication</Heading>
              <Badge color="green">Active & Verified</Badge>
            </div>
            <Text className="text-ui-fg-subtle">
              Mandatory TOTP MFA enforced for all admin accounts (Amazon SP-API DPP
              compliant).
            </Text>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2">
          <div className="rounded-lg border border-ui-border-base p-4">
            <Text size="small" className="text-ui-fg-subtle">
              Session Valid Until
            </Text>
            <Text weight="plus">
              {status?.expires_at
                ? new Date(status.expires_at).toLocaleString()
                : "—"}
            </Text>
          </div>
          <div className="rounded-lg border border-ui-border-base p-4">
            <Text size="small" className="text-ui-fg-subtle">
              Remaining Recovery Codes
            </Text>
            <Text weight="plus">{status?.remaining_recovery_codes ?? 0}</Text>
          </div>
          <div className="rounded-lg border border-ui-border-base p-4">
            <Text size="small" className="text-ui-fg-subtle">
              Lockout Policy
            </Text>
            <Text weight="plus">Max {status?.max_attempts ?? 5} failed attempts</Text>
          </div>
        </div>
      </Container>

      <Container className="p-6 space-y-4">
        <Heading level="h2">Regenerate Recovery Codes</Heading>
        <Text size="small" className="text-ui-fg-subtle">
          Generating new codes immediately invalidates all previous unused recovery
          codes. Enter your current 6-digit authenticator code to confirm.
        </Text>

        {error && (
          <Text size="small" className="text-ui-fg-error">
            {error}
          </Text>
        )}
        {notice && <Text size="small">{notice}</Text>}

        <form onSubmit={handleRegenerateCodes} className="flex flex-wrap items-end gap-3">
          <div className="space-y-1">
            <Label htmlFor="regen-code">Current 6-Digit Code</Label>
            <Input
              id="regen-code"
              inputMode="numeric"
              placeholder="123456"
              maxLength={6}
              value={regenCode}
              onChange={(e) => setRegenCode(e.target.value.replace(/\D/g, ""))}
              required
            />
          </div>
          <Button type="submit" isLoading={busy} disabled={regenCode.length < 6}>
            Regenerate Codes
          </Button>
        </form>
      </Container>

      <Container className="p-6 space-y-4">
        <Heading level="h2">MFA Audit Log</Heading>
        <Table>
          <Table.Header>
            <Table.Row>
              <Table.HeaderCell>Timestamp</Table.HeaderCell>
              <Table.HeaderCell>Event</Table.HeaderCell>
              <Table.HeaderCell>User</Table.HeaderCell>
              <Table.HeaderCell>Actor</Table.HeaderCell>
              <Table.HeaderCell>IP</Table.HeaderCell>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {auditLogs.map((log) => (
              <Table.Row key={log.id}>
                <Table.Cell>
                  {new Date(log.created_at).toLocaleString()}
                </Table.Cell>
                <Table.Cell>
                  <Badge
                    color={
                      log.event.includes("fail") || log.event.includes("lock")
                        ? "red"
                        : log.event.includes("reset")
                        ? "orange"
                        : "green"
                    }
                  >
                    {log.event}
                  </Badge>
                </Table.Cell>
                <Table.Cell className="font-mono text-xs">{log.user_id}</Table.Cell>
                <Table.Cell className="font-mono text-xs">
                  {log.actor_id || "—"}
                </Table.Cell>
                <Table.Cell className="font-mono text-xs">
                  {log.ip || "—"}
                </Table.Cell>
              </Table.Row>
            ))}
            {auditLogs.length === 0 && (
              <Table.Row>
                <Table.Cell>
                  <Text size="small" className="text-ui-fg-subtle">
                    No MFA audit events recorded yet.
                  </Text>
                </Table.Cell>
                <Table.Cell />
                <Table.Cell />
                <Table.Cell />
                <Table.Cell />
              </Table.Row>
            )}
          </Table.Body>
        </Table>
      </Container>
    </div>
  )
}

export const config = defineRouteConfig({
  label: "Security & 2FA",
  icon: ShieldCheck,
})

export default SecurityMfaPage
