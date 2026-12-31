import { ShieldCheck } from "@medusajs/icons"
import SecurityMfaPage from "./routes/security-mfa/page"
import MfaGuardWidget, {
  config as mfaGuardWidgetConfig,
  installMfaFetchInterceptor,
} from "./widgets/mfa-guard-widget"

// Install fetch interceptor at app boot (before React Router shell loaders run)
if (typeof window !== "undefined") {
  installMfaFetchInterceptor()
}

const plugin: {
  widgetModule: { widgets: Array<{ Component: any; zone: string[] }> }
  routeModule: { routes: Array<{ path: string; Component: any }> }
  menuItemModule: { menuItems: Array<{ label: string; path: string; icon?: any }> }
  formModule: { customFields: Record<string, any> }
  displayModule: { displays: Record<string, any> }
  i18nModule: { resources: Record<string, any> }
} = {
  widgetModule: {
    widgets: [
      {
        Component: MfaGuardWidget,
        zone: Array.isArray(mfaGuardWidgetConfig.zone)
          ? mfaGuardWidgetConfig.zone
          : [mfaGuardWidgetConfig.zone],
      },
    ],
  },
  routeModule: {
    routes: [
      {
        path: "/security-mfa",
        Component: SecurityMfaPage,
      },
    ],
  },
  menuItemModule: {
    menuItems: [
      {
        label: "Security & 2FA",
        path: "/security-mfa",
        icon: ShieldCheck,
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
}

export default plugin
export const widgetModule = plugin.widgetModule
export const routeModule = plugin.routeModule
export const menuItemModule = plugin.menuItemModule
export const formModule = plugin.formModule
export const displayModule = plugin.displayModule
export const i18nModule = plugin.i18nModule
export { MfaGuardWidget, SecurityMfaPage }
