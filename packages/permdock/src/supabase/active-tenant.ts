/**
 * The part of a supabase-js client created with the secret key that
 * `setActiveTenant` calls: `auth.admin.updateUserById`, the only Supabase Auth
 * API that writes `app_metadata`.
 */
export type SupabaseAdminAuthClient = {
  readonly auth: {
    readonly admin: {
      readonly updateUserById: (
        uid: string,
        attributes: { app_metadata?: object },
      ) => PromiseLike<{ readonly error: unknown }>;
    };
  };
};

export type SetActiveTenantInput = {
  /**
   * The user whose active tenant changes: the verified `sub`, never a request
   * value.
   */
  readonly user: string;
  /** The tenant to make active, or `null` to clear it. */
  readonly tenant: string | null;
  /**
   * The `app_metadata` key the hook reads, as in `supabase.hook.activeFrom`.
   * Default `active_organization`, the hook's default for a first scope named
   * `organization`.
   */
  readonly key?: string;
};

export type SetActiveTenantResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly error: unknown };

const SAFE_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/u;

/**
 * Stores the user's active tenant in `app_metadata`, where the token hook reads
 * it (`supabase.hook.activeFrom`, default `app_metadata.active_<first scope>`).
 * The next token carries it: call `supabase.auth.refreshSession()` on the
 * user's client afterwards. The hook names the tenant only while the user holds
 * a membership there, so a tenant the user does not hold leaves the claim to
 * `supabase.hook.defaultTenant`.
 *
 * Users cannot write `app_metadata`; `auth.updateUser` writes `user_metadata`,
 * which PermDock never reads. Pass a server-side client created with the secret
 * key, and take `user` from verified claims.
 */
export async function setActiveTenant(
  admin: SupabaseAdminAuthClient,
  input: SetActiveTenantInput,
): Promise<SetActiveTenantResult> {
  const key = input.key ?? "active_organization";
  if (!SAFE_KEY.test(key)) {
    throw new TypeError(`PermDock: unsafe app_metadata key '${key}'`);
  }
  if (input.user === "") {
    throw new TypeError("PermDock: setActiveTenant needs a user id");
  }
  const { error } = await admin.auth.admin.updateUserById(input.user, {
    app_metadata: { [key]: input.tenant },
  });
  return error === null || error === undefined
    ? { ok: true }
    : { ok: false, error };
}
