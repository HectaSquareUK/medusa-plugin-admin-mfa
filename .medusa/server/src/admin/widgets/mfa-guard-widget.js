"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.config = void 0;
exports.installMfaFetchInterceptor = installMfaFetchInterceptor;
const admin_sdk_1 = require("@medusajs/admin-sdk");
const react_1 = require("react");
const INTERCEPTOR_FLAG = "__hectasquareAdminMfaFetchPatched";
const MFA_ROUTE = "/app/security-mfa";
function installMfaFetchInterceptor() {
    if (typeof window === "undefined")
        return;
    const w = window;
    if (w[INTERCEPTOR_FLAG])
        return;
    w[INTERCEPTOR_FLAG] = true;
    const originalFetch = window.fetch.bind(window);
    window.fetch = async (input, init) => {
        const response = await originalFetch(input, init);
        if (response.status === 403 &&
            !window.location.pathname.startsWith(MFA_ROUTE)) {
            try {
                const cloned = response.clone();
                const body = await cloned.json();
                if (body?.code === "MFA_REQUIRED" ||
                    body?.code === "MFA_ENROLLMENT_REQUIRED") {
                    window.location.replace(MFA_ROUTE);
                }
            }
            catch {
                // Non-JSON 403 response; ignore
            }
        }
        return response;
    };
}
const MfaGuardWidget = () => {
    (0, react_1.useEffect)(() => {
        installMfaFetchInterceptor();
        if (window.location.pathname.startsWith(MFA_ROUTE)) {
            return;
        }
        let cancelled = false;
        fetch("/admin/mfa/status", { credentials: "include" })
            .then((res) => (res.ok ? res.json() : null))
            .then((data) => {
            if (cancelled || !data)
                return;
            if ((data.mandatory && !data.enrolled) ||
                (data.enrolled && !data.verified)) {
                window.location.assign(MFA_ROUTE);
            }
        })
            .catch(() => {
            // Middleware enforces MFA server-side even if status check fails
        });
        return () => {
            cancelled = true;
        };
    }, []);
    return null;
};
exports.config = (0, admin_sdk_1.defineWidgetConfig)({
    zone: [
        "order.list.before",
        "product.list.before",
        "customer.list.before",
        "profile.details.before",
    ],
});
exports.default = MfaGuardWidget;
