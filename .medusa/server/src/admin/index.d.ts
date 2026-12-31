import SecurityMfaPage from "./routes/security-mfa/page";
import MfaGuardWidget from "./widgets/mfa-guard-widget";
declare const plugin: {
    widgetModule: {
        widgets: Array<{
            Component: any;
            zone: string[];
        }>;
    };
    routeModule: {
        routes: Array<{
            path: string;
            Component: any;
        }>;
    };
    menuItemModule: {
        menuItems: Array<{
            label: string;
            path: string;
            icon?: any;
        }>;
    };
    formModule: {
        customFields: Record<string, any>;
    };
    displayModule: {
        displays: Record<string, any>;
    };
    i18nModule: {
        resources: Record<string, any>;
    };
};
export default plugin;
export declare const widgetModule: {
    widgets: Array<{
        Component: any;
        zone: string[];
    }>;
};
export declare const routeModule: {
    routes: Array<{
        path: string;
        Component: any;
    }>;
};
export declare const menuItemModule: {
    menuItems: Array<{
        label: string;
        path: string;
        icon?: any;
    }>;
};
export declare const formModule: {
    customFields: Record<string, any>;
};
export declare const displayModule: {
    displays: Record<string, any>;
};
export declare const i18nModule: {
    resources: Record<string, any>;
};
export { MfaGuardWidget, SecurityMfaPage };
