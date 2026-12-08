import { defaultTenantConfig } from "../base.ts";

/** `defaultTenant: false`: no stored active tenant leaves the claim unset. */
export default defaultTenantConfig({ defaultTenant: false });
