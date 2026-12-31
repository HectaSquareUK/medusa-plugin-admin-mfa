"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.config = void 0;
const jsx_runtime_1 = require("react/jsx-runtime");
const admin_sdk_1 = require("@medusajs/admin-sdk");
const icons_1 = require("@medusajs/icons");
const ui_1 = require("@medusajs/ui");
const qrcode_1 = __importDefault(require("qrcode"));
const react_1 = require("react");
const SecurityMfaPage = () => {
    const [status, setStatus] = (0, react_1.useState)(null);
    const [loading, setLoading] = (0, react_1.useState)(true);
    const [busy, setBusy] = (0, react_1.useState)(false);
    const [error, setError] = (0, react_1.useState)(null);
    const [notice, setNotice] = (0, react_1.useState)(null);
    // Enrollment state
    const [pendingFactorId, setPendingFactorId] = (0, react_1.useState)(null);
    const [enrollSecret, setEnrollSecret] = (0, react_1.useState)(null);
    const [qrDataUrl, setQrDataUrl] = (0, react_1.useState)(null);
    const [enrollCode, setEnrollCode] = (0, react_1.useState)("");
    // Recovery codes (shown once after enroll or regenerate)
    const [oneTimeCodes, setOneTimeCodes] = (0, react_1.useState)(null);
    const [codesSavedAck, setCodesSavedAck] = (0, react_1.useState)(false);
    // Challenge verify state
    const [verifyMethod, setVerifyMethod] = (0, react_1.useState)("totp");
    const [verifyCode, setVerifyCode] = (0, react_1.useState)("");
    // Regenerate recovery codes state
    const [regenCode, setRegenCode] = (0, react_1.useState)("");
    // Audit logs
    const [auditLogs, setAuditLogs] = (0, react_1.useState)([]);
    const loadAuditLogs = (0, react_1.useCallback)(async () => {
        try {
            const res = await fetch("/admin/mfa/audit?limit=25", {
                credentials: "include",
            });
            if (!res.ok)
                return;
            const data = await res.json();
            setAuditLogs(data.logs || []);
        }
        catch {
            // Ignore audit load errors for non-verified sessions
        }
    }, []);
    const loadStatus = (0, react_1.useCallback)(async () => {
        setLoading(true);
        setError(null);
        try {
            const res = await fetch("/admin/mfa/status", { credentials: "include" });
            const data = await res.json();
            if (!res.ok) {
                setError(data?.message || "Failed to load MFA status.");
                return;
            }
            setStatus(data);
            if (data.verified) {
                loadAuditLogs();
            }
        }
        catch (e) {
            setError(e?.message || "Network error loading MFA status.");
        }
        finally {
            setLoading(false);
        }
    }, [loadAuditLogs]);
    (0, react_1.useEffect)(() => {
        loadStatus();
    }, [loadStatus]);
    const startEnrollment = (0, react_1.useCallback)(async () => {
        setBusy(true);
        setError(null);
        setNotice(null);
        try {
            const res = await fetch("/auth/mfa/factors", {
                method: "POST",
                credentials: "include",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ provider: "totp" }),
            });
            const data = await res.json();
            if (!res.ok) {
                setError(data?.message || "Unable to start 2FA enrollment.");
                return;
            }
            setPendingFactorId(data.factor?.id || null);
            setEnrollSecret(data.secret || null);
            if (data.otpauth_url) {
                const url = await qrcode_1.default.toDataURL(data.otpauth_url, {
                    width: 220,
                    margin: 2,
                });
                setQrDataUrl(url);
            }
        }
        catch (e) {
            setError(e?.message || "Failed to start enrollment.");
        }
        finally {
            setBusy(false);
        }
    }, []);
    (0, react_1.useEffect)(() => {
        if (status &&
            !status.enrolled &&
            !pendingFactorId &&
            !oneTimeCodes &&
            !loading) {
            startEnrollment();
        }
    }, [status, pendingFactorId, oneTimeCodes, loading, startEnrollment]);
    const handleConfirmEnrollment = async (e) => {
        e.preventDefault();
        if (!pendingFactorId)
            return;
        setBusy(true);
        setError(null);
        try {
            const res = await fetch(`/auth/mfa/factors/${pendingFactorId}/verify`, {
                method: "POST",
                credentials: "include",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ code: enrollCode.trim() }),
            });
            const data = await res.json();
            if (!res.ok) {
                setError(data?.message || "Invalid verification code.");
                return;
            }
            setOneTimeCodes(data.recovery_codes || []);
            setCodesSavedAck(false);
            setPendingFactorId(null);
            setEnrollSecret(null);
            setQrDataUrl(null);
            setEnrollCode("");
            setNotice("Two-factor authentication enabled. Save your recovery codes below.");
            await loadStatus();
        }
        catch (e) {
            setError(e?.message || "Verification failed.");
        }
        finally {
            setBusy(false);
        }
    };
    const handleVerifyChallenge = async (e) => {
        e.preventDefault();
        const challengeId = status?.active_challenge?.id;
        if (!challengeId) {
            await loadStatus();
            return;
        }
        setBusy(true);
        setError(null);
        try {
            const res = await fetch(`/auth/mfa/challenges/${challengeId}/verify`, {
                method: "POST",
                credentials: "include",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    method: verifyMethod,
                    code: verifyCode.trim(),
                }),
            });
            const data = await res.json();
            if (!res.ok) {
                setError(data?.message || "Verification failed.");
                await loadStatus();
                return;
            }
            setVerifyCode("");
            setNotice("Session verified. Redirecting to dashboard...");
            await loadStatus();
            window.location.assign("/app/orders");
        }
        catch (e) {
            setError(e?.message || "Verification failed.");
        }
        finally {
            setBusy(false);
        }
    };
    const handleRegenerateCodes = async (e) => {
        e.preventDefault();
        setBusy(true);
        setError(null);
        setNotice(null);
        try {
            const res = await fetch("/auth/mfa/recovery-codes", {
                method: "POST",
                credentials: "include",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ code: regenCode.trim() }),
            });
            const data = await res.json();
            if (!res.ok) {
                setError(data?.message || "Unable to regenerate recovery codes.");
                return;
            }
            setOneTimeCodes(data.recovery_codes || []);
            setCodesSavedAck(false);
            setRegenCode("");
            setNotice("New recovery codes generated. Previous unused codes are now invalidated.");
            await loadStatus();
        }
        catch (e) {
            setError(e?.message || "Failed to regenerate recovery codes.");
        }
        finally {
            setBusy(false);
        }
    };
    const handleCopyCodes = async () => {
        if (!oneTimeCodes)
            return;
        await navigator.clipboard.writeText(oneTimeCodes.join("\n"));
        setNotice("Recovery codes copied to clipboard.");
    };
    const handleDownloadCodes = () => {
        if (!oneTimeCodes)
            return;
        const content = [
            `${status?.issuer || "HectaStation"} Admin MFA Recovery Codes`,
            `Account: ${status?.email || "admin"}`,
            `Generated: ${new Date().toISOString()}`,
            "",
            "Each code can be used ONCE if you lose access to your authenticator app.",
            "Store this file in a password manager or secure offline vault.",
            "",
            ...oneTimeCodes,
        ].join("\n");
        const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "hectastation-mfa-recovery-codes.txt";
        a.click();
        URL.revokeObjectURL(url);
    };
    const handleSignOut = async () => {
        await fetch("/auth/session", { method: "DELETE", credentials: "include" });
        window.location.assign("/app/login");
    };
    if (loading && !status) {
        return ((0, jsx_runtime_1.jsx)("div", { className: "fixed inset-0 z-50 bg-ui-bg-subtle overflow-y-auto flex items-center justify-center p-4", children: (0, jsx_runtime_1.jsx)(ui_1.Container, { className: "p-8 w-full max-w-2xl shadow-elevation-card-rest", children: (0, jsx_runtime_1.jsx)(ui_1.Text, { className: "text-ui-fg-subtle", children: "Loading security status..." }) }) }));
    }
    // State 2: One-time recovery codes display
    if (oneTimeCodes && oneTimeCodes.length > 0) {
        return ((0, jsx_runtime_1.jsx)("div", { className: "fixed inset-0 z-50 bg-ui-bg-subtle overflow-y-auto flex items-center justify-center p-4", children: (0, jsx_runtime_1.jsxs)(ui_1.Container, { className: "p-8 w-full max-w-2xl shadow-elevation-card-rest space-y-6", children: [(0, jsx_runtime_1.jsxs)("div", { className: "space-y-2", children: [(0, jsx_runtime_1.jsx)(ui_1.Badge, { color: "green", children: "2FA Active" }), (0, jsx_runtime_1.jsx)(ui_1.Heading, { level: "h1", children: "Save Your Recovery Codes" }), (0, jsx_runtime_1.jsxs)(ui_1.Text, { className: "text-ui-fg-subtle", children: ["These ", oneTimeCodes.length, " single-use codes will only be shown once. Save them securely in case you lose access to your authenticator app."] })] }), notice && ((0, jsx_runtime_1.jsx)("div", { className: "rounded-md border border-ui-border-base bg-ui-bg-subtle p-3", children: (0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", children: notice }) })), (0, jsx_runtime_1.jsx)("div", { className: "grid grid-cols-2 gap-3 rounded-lg border border-ui-border-base bg-ui-bg-subtle p-4 font-mono text-sm", children: oneTimeCodes.map((c) => ((0, jsx_runtime_1.jsx)("div", { className: "rounded border border-ui-border-base bg-ui-bg-base px-3 py-2 text-center select-all", children: c }, c))) }), (0, jsx_runtime_1.jsxs)("div", { className: "flex flex-wrap gap-3", children: [(0, jsx_runtime_1.jsx)(ui_1.Button, { variant: "secondary", onClick: handleCopyCodes, children: "Copy All Codes" }), (0, jsx_runtime_1.jsx)(ui_1.Button, { variant: "secondary", onClick: handleDownloadCodes, children: "Download .txt" })] }), (0, jsx_runtime_1.jsxs)("div", { className: "flex items-center gap-3 pt-2", children: [(0, jsx_runtime_1.jsx)(ui_1.Checkbox, { id: "mfa-ack", checked: codesSavedAck, onCheckedChange: (v) => setCodesSavedAck(Boolean(v)) }), (0, jsx_runtime_1.jsx)(ui_1.Label, { htmlFor: "mfa-ack", children: "I have saved these recovery codes in a safe place." })] }), (0, jsx_runtime_1.jsx)(ui_1.Button, { disabled: !codesSavedAck, onClick: () => {
                            setOneTimeCodes(null);
                            window.location.assign("/app/orders");
                        }, children: "Continue to Dashboard" })] }) }));
    }
    // State 1: Mandatory Enrollment (QR + secret + 6-digit verify)
    if (status && !status.enrolled) {
        return ((0, jsx_runtime_1.jsx)("div", { className: "fixed inset-0 z-50 bg-ui-bg-subtle overflow-y-auto flex items-center justify-center p-4", children: (0, jsx_runtime_1.jsxs)(ui_1.Container, { className: "p-8 w-full max-w-2xl shadow-elevation-card-rest space-y-6", children: [(0, jsx_runtime_1.jsxs)("div", { className: "space-y-2", children: [(0, jsx_runtime_1.jsx)(ui_1.Badge, { color: "orange", children: "Required" }), (0, jsx_runtime_1.jsx)(ui_1.Heading, { level: "h1", children: "Set Up Two-Factor Authentication" }), (0, jsx_runtime_1.jsx)(ui_1.Text, { className: "text-ui-fg-subtle", children: "For Amazon SP-API security compliance, every admin account must use a TOTP authenticator app (Google Authenticator, Authy, 1Password, or Microsoft Authenticator)." })] }), error && ((0, jsx_runtime_1.jsx)("div", { className: "rounded-md border border-ui-border-error bg-ui-bg-subtle p-3", children: (0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", className: "text-ui-fg-error", children: error }) })), (0, jsx_runtime_1.jsxs)("div", { className: "flex flex-col sm:flex-row gap-6 items-start rounded-lg border border-ui-border-base p-5", children: [(0, jsx_runtime_1.jsx)("div", { className: "shrink-0 bg-white p-2 rounded border border-ui-border-base", children: qrDataUrl ? ((0, jsx_runtime_1.jsx)("img", { src: qrDataUrl, alt: "TOTP QR Code", width: 200, height: 200 })) : ((0, jsx_runtime_1.jsx)("div", { className: "w-[200px] h-[200px] flex items-center justify-center", children: (0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", className: "text-ui-fg-subtle", children: "Generating QR..." }) })) }), (0, jsx_runtime_1.jsxs)("div", { className: "space-y-3 flex-1", children: [(0, jsx_runtime_1.jsx)(ui_1.Text, { weight: "plus", children: "1. Scan with your authenticator app" }), (0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", className: "text-ui-fg-subtle", children: "Can't scan the QR code? Enter this setup key manually:" }), (0, jsx_runtime_1.jsxs)("div", { className: "flex items-center gap-2", children: [(0, jsx_runtime_1.jsx)("code", { className: "rounded border border-ui-border-base bg-ui-bg-subtle px-3 py-2 text-xs font-mono break-all select-all", children: enrollSecret || "..." }), enrollSecret && ((0, jsx_runtime_1.jsx)(ui_1.Button, { size: "small", variant: "secondary", onClick: () => navigator.clipboard.writeText(enrollSecret), children: "Copy" }))] }), (0, jsx_runtime_1.jsxs)(ui_1.Text, { size: "small", className: "text-ui-fg-subtle", children: ["Issuer: ", (0, jsx_runtime_1.jsx)("strong", { children: status.issuer }), " \u2022 Account:", " ", (0, jsx_runtime_1.jsx)("strong", { children: status.email || "admin" })] })] })] }), (0, jsx_runtime_1.jsxs)("form", { onSubmit: handleConfirmEnrollment, className: "space-y-4", children: [(0, jsx_runtime_1.jsxs)("div", { className: "space-y-2", children: [(0, jsx_runtime_1.jsx)(ui_1.Label, { htmlFor: "enroll-code", children: "2. Enter the 6-digit code from your app" }), (0, jsx_runtime_1.jsx)(ui_1.Input, { id: "enroll-code", inputMode: "numeric", autoComplete: "one-time-code", placeholder: "123456", maxLength: 6, value: enrollCode, onChange: (e) => setEnrollCode(e.target.value.replace(/\D/g, "")), required: true })] }), (0, jsx_runtime_1.jsxs)("div", { className: "flex items-center gap-3", children: [(0, jsx_runtime_1.jsx)(ui_1.Button, { type: "submit", isLoading: busy, disabled: enrollCode.length < 6, children: "Verify & Enable 2FA" }), (0, jsx_runtime_1.jsx)(ui_1.Button, { type: "button", variant: "secondary", onClick: handleSignOut, children: "Sign Out" })] })] })] }) }));
    }
    // State 3: Challenge Verification (enrolled, not yet verified for this session)
    if (status && status.enrolled && !status.verified) {
        const isLocked = status.locked_until && new Date(status.locked_until).getTime() > Date.now();
        return ((0, jsx_runtime_1.jsx)("div", { className: "fixed inset-0 z-50 bg-ui-bg-subtle overflow-y-auto flex items-center justify-center p-4", children: (0, jsx_runtime_1.jsxs)(ui_1.Container, { className: "p-8 w-full max-w-lg shadow-elevation-card-rest space-y-6", children: [(0, jsx_runtime_1.jsxs)("div", { className: "space-y-2", children: [(0, jsx_runtime_1.jsx)(ui_1.Badge, { color: isLocked ? "red" : "blue", children: isLocked ? "Account Locked" : "Verification Required" }), (0, jsx_runtime_1.jsx)(ui_1.Heading, { level: "h1", children: "Two-Factor Verification" }), (0, jsx_runtime_1.jsx)(ui_1.Text, { className: "text-ui-fg-subtle", children: verifyMethod === "totp"
                                    ? "Enter the 6-digit code from your authenticator app to access the admin dashboard."
                                    : "Enter one of your unused single-use recovery codes." })] }), error && ((0, jsx_runtime_1.jsx)("div", { className: "rounded-md border border-ui-border-error bg-ui-bg-subtle p-3", children: (0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", className: "text-ui-fg-error", children: error }) })), isLocked && status.locked_until && ((0, jsx_runtime_1.jsx)("div", { className: "rounded-md border border-ui-border-error bg-ui-bg-subtle p-3", children: (0, jsx_runtime_1.jsxs)(ui_1.Text, { size: "small", className: "text-ui-fg-error", children: ["Locked until ", new Date(status.locked_until).toLocaleTimeString(), " due to repeated failed attempts (", status.failed_attempts, "/", status.max_attempts, ")."] }) })), (0, jsx_runtime_1.jsxs)("form", { onSubmit: handleVerifyChallenge, className: "space-y-4", children: [(0, jsx_runtime_1.jsxs)("div", { className: "space-y-2", children: [(0, jsx_runtime_1.jsx)(ui_1.Label, { htmlFor: "verify-code", children: verifyMethod === "totp" ? "6-Digit Code" : "Recovery Code" }), (0, jsx_runtime_1.jsx)(ui_1.Input, { id: "verify-code", autoComplete: "one-time-code", inputMode: verifyMethod === "totp" ? "numeric" : "text", placeholder: verifyMethod === "totp" ? "123456" : "XXXX-XXXX-XX", value: verifyCode, onChange: (e) => setVerifyCode(e.target.value), disabled: Boolean(isLocked), required: true })] }), (0, jsx_runtime_1.jsxs)("div", { className: "flex flex-wrap items-center gap-3", children: [(0, jsx_runtime_1.jsx)(ui_1.Button, { type: "submit", isLoading: busy, disabled: Boolean(isLocked) || verifyCode.trim().length < 6, children: "Verify & Enter Dashboard" }), (0, jsx_runtime_1.jsx)(ui_1.Button, { type: "button", variant: "secondary", onClick: () => {
                                            setVerifyMethod((m) => m === "totp" ? "recovery_code" : "totp");
                                            setVerifyCode("");
                                            setError(null);
                                        }, children: verifyMethod === "totp"
                                            ? "Use a recovery code"
                                            : "Use authenticator app" })] })] }), (0, jsx_runtime_1.jsxs)("div", { className: "pt-2 border-t border-ui-border-base flex items-center justify-between", children: [(0, jsx_runtime_1.jsxs)(ui_1.Text, { size: "small", className: "text-ui-fg-subtle", children: ["Remaining recovery codes: ", status.remaining_recovery_codes] }), (0, jsx_runtime_1.jsx)(ui_1.Button, { size: "small", variant: "transparent", onClick: handleSignOut, children: "Sign Out" })] })] }) }));
    }
    // State 4: Verified Management & Audit Log
    return ((0, jsx_runtime_1.jsxs)("div", { className: "flex flex-col gap-6", children: [(0, jsx_runtime_1.jsxs)(ui_1.Container, { className: "p-6 space-y-4", children: [(0, jsx_runtime_1.jsx)("div", { className: "flex items-center justify-between", children: (0, jsx_runtime_1.jsxs)("div", { className: "space-y-1", children: [(0, jsx_runtime_1.jsxs)("div", { className: "flex items-center gap-2", children: [(0, jsx_runtime_1.jsx)(ui_1.Heading, { level: "h1", children: "Security & Two-Factor Authentication" }), (0, jsx_runtime_1.jsx)(ui_1.Badge, { color: "green", children: "Active & Verified" })] }), (0, jsx_runtime_1.jsx)(ui_1.Text, { className: "text-ui-fg-subtle", children: "Mandatory TOTP MFA enforced for all admin accounts (Amazon SP-API DPP compliant)." })] }) }), (0, jsx_runtime_1.jsxs)("div", { className: "grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2", children: [(0, jsx_runtime_1.jsxs)("div", { className: "rounded-lg border border-ui-border-base p-4", children: [(0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", className: "text-ui-fg-subtle", children: "Session Valid Until" }), (0, jsx_runtime_1.jsx)(ui_1.Text, { weight: "plus", children: status?.expires_at
                                            ? new Date(status.expires_at).toLocaleString()
                                            : "—" })] }), (0, jsx_runtime_1.jsxs)("div", { className: "rounded-lg border border-ui-border-base p-4", children: [(0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", className: "text-ui-fg-subtle", children: "Remaining Recovery Codes" }), (0, jsx_runtime_1.jsx)(ui_1.Text, { weight: "plus", children: status?.remaining_recovery_codes ?? 0 })] }), (0, jsx_runtime_1.jsxs)("div", { className: "rounded-lg border border-ui-border-base p-4", children: [(0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", className: "text-ui-fg-subtle", children: "Lockout Policy" }), (0, jsx_runtime_1.jsxs)(ui_1.Text, { weight: "plus", children: ["Max ", status?.max_attempts ?? 5, " failed attempts"] })] })] })] }), (0, jsx_runtime_1.jsxs)(ui_1.Container, { className: "p-6 space-y-4", children: [(0, jsx_runtime_1.jsx)(ui_1.Heading, { level: "h2", children: "Regenerate Recovery Codes" }), (0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", className: "text-ui-fg-subtle", children: "Generating new codes immediately invalidates all previous unused recovery codes. Enter your current 6-digit authenticator code to confirm." }), error && ((0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", className: "text-ui-fg-error", children: error })), notice && (0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", children: notice }), (0, jsx_runtime_1.jsxs)("form", { onSubmit: handleRegenerateCodes, className: "flex flex-wrap items-end gap-3", children: [(0, jsx_runtime_1.jsxs)("div", { className: "space-y-1", children: [(0, jsx_runtime_1.jsx)(ui_1.Label, { htmlFor: "regen-code", children: "Current 6-Digit Code" }), (0, jsx_runtime_1.jsx)(ui_1.Input, { id: "regen-code", inputMode: "numeric", placeholder: "123456", maxLength: 6, value: regenCode, onChange: (e) => setRegenCode(e.target.value.replace(/\D/g, "")), required: true })] }), (0, jsx_runtime_1.jsx)(ui_1.Button, { type: "submit", isLoading: busy, disabled: regenCode.length < 6, children: "Regenerate Codes" })] })] }), (0, jsx_runtime_1.jsxs)(ui_1.Container, { className: "p-6 space-y-4", children: [(0, jsx_runtime_1.jsx)(ui_1.Heading, { level: "h2", children: "MFA Audit Log" }), (0, jsx_runtime_1.jsxs)(ui_1.Table, { children: [(0, jsx_runtime_1.jsx)(ui_1.Table.Header, { children: (0, jsx_runtime_1.jsxs)(ui_1.Table.Row, { children: [(0, jsx_runtime_1.jsx)(ui_1.Table.HeaderCell, { children: "Timestamp" }), (0, jsx_runtime_1.jsx)(ui_1.Table.HeaderCell, { children: "Event" }), (0, jsx_runtime_1.jsx)(ui_1.Table.HeaderCell, { children: "User" }), (0, jsx_runtime_1.jsx)(ui_1.Table.HeaderCell, { children: "Actor" }), (0, jsx_runtime_1.jsx)(ui_1.Table.HeaderCell, { children: "IP" })] }) }), (0, jsx_runtime_1.jsxs)(ui_1.Table.Body, { children: [auditLogs.map((log) => ((0, jsx_runtime_1.jsxs)(ui_1.Table.Row, { children: [(0, jsx_runtime_1.jsx)(ui_1.Table.Cell, { children: new Date(log.created_at).toLocaleString() }), (0, jsx_runtime_1.jsx)(ui_1.Table.Cell, { children: (0, jsx_runtime_1.jsx)(ui_1.Badge, { color: log.event.includes("fail") || log.event.includes("lock")
                                                        ? "red"
                                                        : log.event.includes("reset")
                                                            ? "orange"
                                                            : "green", children: log.event }) }), (0, jsx_runtime_1.jsx)(ui_1.Table.Cell, { className: "font-mono text-xs", children: log.user_id }), (0, jsx_runtime_1.jsx)(ui_1.Table.Cell, { className: "font-mono text-xs", children: log.actor_id || "—" }), (0, jsx_runtime_1.jsx)(ui_1.Table.Cell, { className: "font-mono text-xs", children: log.ip || "—" })] }, log.id))), auditLogs.length === 0 && ((0, jsx_runtime_1.jsxs)(ui_1.Table.Row, { children: [(0, jsx_runtime_1.jsx)(ui_1.Table.Cell, { children: (0, jsx_runtime_1.jsx)(ui_1.Text, { size: "small", className: "text-ui-fg-subtle", children: "No MFA audit events recorded yet." }) }), (0, jsx_runtime_1.jsx)(ui_1.Table.Cell, {}), (0, jsx_runtime_1.jsx)(ui_1.Table.Cell, {}), (0, jsx_runtime_1.jsx)(ui_1.Table.Cell, {}), (0, jsx_runtime_1.jsx)(ui_1.Table.Cell, {})] }))] })] })] })] }));
};
exports.config = (0, admin_sdk_1.defineRouteConfig)({
    label: "Security & 2FA",
    icon: icons_1.ShieldCheck,
});
exports.default = SecurityMfaPage;
