import type { ApprovalStore } from "../approvals/types.ts";
import type { ApiKeySubjectOptions } from "../server/credentials.ts";
import type { AppCacheOptions } from "./app-caches.ts";
import type { ClaimsMap } from "./claims-map.ts";
import type { InstanceOptions } from "./instance-options.ts";
import type { PermDockOptions } from "./permdock.ts";
import type { SubjectCache } from "./subject-cache.ts";
import type { VersionCache } from "./version-cache.ts";

/**
 * How strict `definePermDock` is about the services the policy needs. `dev`
 * fills in in-process defaults (a memory approval store and a memory limit
 * store) so a new app runs before any infrastructure exists. `prod` throws at
 * startup when a grant needs a service the app does not configure, instead of
 * denying at run time.
 */
export type AppProfile = "dev" | "prod";

/**
 * Everything an app wires once and every adapter reads: the data sources, the
 * opt-in features and the services. An adapter's own options win over these,
 * key by key.
 */
export type AppOptions<TClient extends object = object> = InstanceOptions &
  Pick<PermDockOptions, "settings"> & {
    /**
     * The sources of one client, such as a request-scoped or lazily created
     * admin client. `app.forClient(client)` calls it once per client and caches
     * the answer in a `WeakMap`, so a client the app no longer holds is
     * collected with its sources.
     */
    readonly sources?: (client: TClient) => ClientSources;
    /** Where approval requests open and resume, for every adapter. */
    readonly store?: ApprovalStore;
    readonly profile?: AppProfile;
    /** The process-wide authorization version cache, for every adapter. */
    readonly versions?: VersionCache;
    /** The process-wide `subject_for` record cache, for the Supabase sources. */
    readonly subjects?: SubjectCache;
    /**
     * Builds `versions`, `instances` and `subjects` together, on one staleness
     * window. A cache the app passes itself is kept.
     */
    readonly cache?: AppCacheOptions;
    /**
     * How verified claims map to a principal, for `fromClaims`. Adapters do not
     * read it: `authorizationHooks` has its own `claims` loader.
     */
    readonly claims?: ClaimsMap;
    /** The API key verifier options, for `fromApiKey`. */
    readonly credentials?: Omit<ApiKeySubjectOptions, "permissions">;
    /**
     * How `claimsFirst` handles stale tokens on `write` and `database-write`.
     * Default `"check"` reads the stored version; `"refused-by-database"`
     * trusts the token's own `authz_ver` and `custom_roles_ver` claims when the
     * database refuses stale tokens (`supabase.hook.staleTokens: 'refuse'`).
     */
    readonly staleTokens?: "check" | "refused-by-database";
  };

/** What `AppOptions.sources` answers for one client. */
export type ClientSources = Pick<
  InstanceOptions,
  "memberships" | "customRoles"
> & { readonly subjects?: SubjectCache };

/**
 * The app definition `definePermDock` attached to a policy, as read back by
 * core and adapters.
 */
export type AppDefinition = Omit<AppOptions, "sources" | "cache"> & {
  readonly profile: AppProfile;
  readonly sources?: (client: never) => ClientSources;
};

// Symbol.for: one key across copies of this module (two bundler chunks, or a
// dist and a source import), so an adapter always sees the app definition.
export const APP: symbol = Symbol.for("permdock.app");

/**
 * The app definition bound to `policy` by `definePermDock`, or `undefined` for
 * a plain policy.
 */
export function appOf(policy: object): AppDefinition | undefined {
  const value: unknown = Reflect.get(policy, APP);
  // SAFETY: definePermDock is the only writer of APP and stores a frozen AppDefinition.
  return value === undefined ? undefined : (value as AppDefinition);
}

/**
 * `options` with the app's values under it, key by key, for an adapter factory
 * to call first: `options = withApp(policy, options)`.
 */
export function withApp<T extends object>(policy: object, options: T): T {
  const app = appOf(policy);
  if (app === undefined) {
    return options;
  }
  const {
    profile: _profile,
    sources: _sources,
    claims: _claims,
    credentials: _credentials,
    staleTokens: _staleTokens,
    ...values
  } = app;
  const merged: Record<string, unknown> = { ...values };
  for (const [key, value] of Object.entries(options)) {
    if (value !== undefined) {
      merged[key] = value;
    }
  }
  // SAFETY: merged holds every key of options with its own value, plus AppOptions keys the adapter type leaves optional.
  return merged as T;
}
