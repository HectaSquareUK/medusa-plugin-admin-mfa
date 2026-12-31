"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.SecurityMfaPage = exports.MfaGuardWidget = exports.i18nModule = exports.displayModule = exports.formModule = exports.menuItemModule = exports.routeModule = exports.widgetModule = void 0;
const icons_1 = require("@medusajs/icons");
const page_1 = __importDefault(require("./routes/security-mfa/page"));
exports.SecurityMfaPage = page_1.default;
const mfa_guard_widget_1 = __importStar(require("./widgets/mfa-guard-widget"));
exports.MfaGuardWidget = mfa_guard_widget_1.default;
// Install fetch interceptor at app boot (before React Router shell loaders run)
if (typeof window !== "undefined") {
    (0, mfa_guard_widget_1.installMfaFetchInterceptor)();
}
const plugin = {
    widgetModule: {
        widgets: [
            {
                Component: mfa_guard_widget_1.default,
                zone: Array.isArray(mfa_guard_widget_1.config.zone)
                    ? mfa_guard_widget_1.config.zone
                    : [mfa_guard_widget_1.config.zone],
            },
        ],
    },
    routeModule: {
        routes: [
            {
                path: "/security-mfa",
                Component: page_1.default,
            },
        ],
    },
    menuItemModule: {
        menuItems: [
            {
                label: "Security & 2FA",
                path: "/security-mfa",
                icon: icons_1.ShieldCheck,
            },
        ],
    },
    formModule: {
        customFields: {},
    },
    displayModule: {
        displays: {},
    },
    i18nModule: {
        resources: {},
    },
};
exports.default = plugin;
exports.widgetModule = plugin.widgetModule;
exports.routeModule = plugin.routeModule;
exports.menuItemModule = plugin.menuItemModule;
exports.formModule = plugin.formModule;
exports.displayModule = plugin.displayModule;
exports.i18nModule = plugin.i18nModule;
