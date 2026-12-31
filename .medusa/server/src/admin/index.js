"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.MfaGuardWidget = exports.SecurityMfaPage = void 0;
var page_1 = require("./routes/security-mfa/page");
Object.defineProperty(exports, "SecurityMfaPage", { enumerable: true, get: function () { return __importDefault(page_1).default; } });
var mfa_guard_widget_1 = require("./widgets/mfa-guard-widget");
Object.defineProperty(exports, "MfaGuardWidget", { enumerable: true, get: function () { return __importDefault(mfa_guard_widget_1).default; } });
