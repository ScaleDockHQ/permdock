/**
 * The default size budget, in bytes of JSON, for the hook's claims: 4
 * UUID-keyed single-role memberships as an array and 9 in the compact form the
 * hook writes. It is the largest multiple of 64 at which `permdock claims size`
 * reports one cookie chunk for an OAuth sign-in: a claim that fills it makes a
 * `tokens-only` session cookie of 3,163 characters, and one chunk holds 3,180.
 */
export const supabaseMembershipsBudget = 384;

/**
 * The default claim that carries the active first-scope id: the hook writes it,
 * `subjectFromSupabase` reads it, and the RLS helpers compare with it.
 * `rls.tenantClaim` and the `tenant` option change it.
 */
export const supabaseTenantClaim = "tenant_id";

/**
 * The claim that carries the custom-role version of the active first-scope
 * instance, written by the hook when custom roles live in the `permdock`
 * tables.
 */
export const CUSTOM_ROLES_VERSION_CLAIM = "custom_roles_ver";
