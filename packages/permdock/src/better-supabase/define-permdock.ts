import type { AuthorizationHooks } from "better-supabase/contract";

import type {
  PermDockQuery,
  PermDockDefinition,
} from "../app/define-permdock.ts";
import type { AppOptions } from "../core/app.ts";
import type { PermissionCheck, PermissionState } from "../core/checks.ts";
import type { PermDock, SnapshotOptions } from "../core/permdock.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { Snapshot } from "../core/snapshot-types.ts";
import type { Principal, Subject } from "../core/subject.ts";
import type { VersionCache } from "../core/version-cache.ts";
import type { Warmable } from "../core/warm.ts";
import type { SupabaseClaimsClient } from "../supabase/client-subject.ts";
import type { PostgrestSourcesOptions } from "../supabase/postgrest.ts";
import type { SupabaseSubjectOptions } from "../supabase/types.ts";
import type { AuthorizerOptions } from "./authorizer.ts";
import type { AuthorizationHooksOptions } from "./hooks.ts";
import type {
  PermDockFor,
  PermDockForInput,
  PermDockForQuery,
} from "./permdock-for.ts";
import type { BetterSupabaseSubjectOptions } from "./subject.ts";

import { definePermDock as defineApp } from "../app/define-permdock.ts";
import { compact, isRecord } from "../core/compact.ts";
import { getPermDock } from "../core/permdock.ts";
import {
  lazySupabaseSources,
  ownedCaches,
  supabaseClientSources,
  withMembers,
} from "../supabase/app-members.ts";
import { subjectFromSupabaseClient } from "../supabase/client-subject.ts";
import { SUPABASE_OPTIONS } from "../supabase/definition-options.ts";
import { subjectFromSupabase } from "../supabase/subject.ts";
import { authorizer } from "./authorizer.ts";
import { authorizationHooks } from "./hooks.ts";
import { getPermissions, permdockFor } from "./permdock-for.ts";

type AuthorizerExtra<V extends PolicyVocabulary> = Omit<
  AuthorizerOptions<V>,
  "policy" | "permdockFor"
>;

export type BetterSupabaseNextOptions<V extends PolicyVocabulary> =
  AuthorizerExtra<V> & {
    readonly hooks?: Omit<
      AuthorizationHooksOptions<V>,
      "policy" | "permdockFor"
    >;
  };

/** The query `fromClaims` takes: a request, plus a known authorization version. */
export type BetterSupabaseQuery = PermDockQuery & { readonly version?: number };

export type BetterSupabaseServerInput = {
  readonly subject: Subject;
  readonly tenant?: string;
  readonly operations?: Readonly<Record<string, unknown>>;
};

/** What `getSnapshot` builds: always one tenant's snapshot. */
export type BetterSupabaseSnapshotQuery = Pick<
  SnapshotOptions,
  "include" | "omitAssignable" | "omitStatic"
> & {
  /**
   * The tenant the snapshot is for, such as `bsb.bootstrap()`'s `tenant`. A
   * tenant without a membership, or `null`, lists no tenant.
   */
  readonly tenant: string | null;
};

/**
 * What `next()` returns: `authorization` hooks, `authorizer` decision gate and
 * `versions` for better-supabase's `createNext`, plus `getSnapshot` for the
 * provider.
 */
export type BetterSupabaseNext<V extends PolicyVocabulary> = {
  readonly authorization: AuthorizationHooks & Warmable;
  readonly authorizer: ReturnType<typeof authorizer<V>>;
  readonly versions: VersionCache;
  /**
   * The snapshot of one tenant for a session, a `bsb.bootstrap()` or
   * `bsb.getAccess()` result, or a subject. It lists only that tenant's
   * memberships, so its size stays flat however many the user holds. A
   * bootstrap that read `permdock_subject(tenant)` seeds the subject read. With
   * `omitStatic`, pass the generated `clientBundle` to the provider's `bundle`
   * prop.
   */
  readonly getSnapshot: (
    source: PermDockForInput,
    query: BetterSupabaseSnapshotQuery,
  ) => Promise<Snapshot>;
};

export type BetterSupabaseDefineOptions<TClient extends object = object> = Omit<
  AppOptions<TClient>,
  "claims"
> & {
  /** The shared admin client. Called once, the first time `client()` runs. */
  readonly client?: () => TClient | Promise<TClient>;
  readonly apiKeys?: BetterSupabaseSubjectOptions["apiKeys"];
  /**
   * How verified claims map to a subject (`subjectFromSupabase`) for
   * `fromClaims`, `fromClient` and `permdock/supabase/middleware`'s
   * `createPermDock(definition)`.
   */
  readonly subject?: SupabaseSubjectOptions;
  /** The `supabase.hook.api` setting the hook file was generated with. */
  readonly api?: PostgrestSourcesOptions["api"];
  readonly clients?: Readonly<Record<string, string>>;
  /**
   * How custom roles are read from `postgrestSources`. Pass `"held"` to read
   * only the roles the subject holds (matching `customRoleSource(..., { read:
   * "held" })`).
   */
  readonly customRolesRead?: "all" | "held";
  readonly maxStaleMs?: number;
  readonly onSourceCall?: PostgrestSourcesOptions["onSourceCall"];
};

type AppMembers<
  V extends PolicyVocabulary,
  TClient extends object,
  TUser,
  TPrincipal extends Principal,
> = PermDockDefinition<TUser, TPrincipal, V, TClient>;

/** The better-supabase definition: the app members, plus the adapter members. */
export type BetterSupabasePermDock<
  TUser = unknown,
  TPrincipal extends Principal = Principal,
  V extends PolicyVocabulary = PolicyVocabulary,
  TClient extends object = object,
> = AppMembers<V, TClient, TUser, TPrincipal> & {
  readonly client: () => Promise<TClient>;
  /**
   * The instance for claims a Supabase client already verified, decoded as
   * `permdock/supabase`'s `fromClaims` decodes them: `subjectFromSupabase` with
   * the `subject` option, so the hook's compact `memberships` and
   * `memberships_truncated` are read. `null` is anonymous.
   */
  readonly fromClaims: (
    claims: Readonly<Record<string, unknown>> | null,
    query?: BetterSupabaseQuery,
  ) => Promise<PermDock<V>>;
  /** The instance for the session of a supabase-js or `@supabase/ssr` client. */
  readonly fromClient: (
    client: SupabaseClaimsClient,
    query?: PermDockQuery,
  ) => Promise<PermDock<V>>;
  readonly server: (input: BetterSupabaseServerInput) => Promise<PermDock<V>>;
  readonly authorizer: (
    extra?: AuthorizerExtra<V>,
  ) => ReturnType<typeof authorizer<V>>;
  readonly permdockFor: PermDockFor<V>;
  readonly next: (
    extra?: BetterSupabaseNextOptions<V>,
  ) => BetterSupabaseNext<V>;
  readonly getPermissions: <K extends string>(
    input: PermDockForInput,
    checks: Readonly<Record<K, PermissionCheck>>,
    query?: PermDockForQuery | string | null,
  ) => Promise<Readonly<Record<K, PermissionState>>>;
};

function withVersion<
  TUser,
  TPrincipal extends Principal,
  V extends PolicyVocabulary,
  TClient extends object,
>(
  app: PermDockDefinition<TUser, TPrincipal, V, TClient>,
  permdock: PermDock<V>,
  query: BetterSupabaseQuery | undefined,
): Promise<PermDock<V>> {
  const version = query?.version;
  if (version === undefined) {
    return Promise.resolve(permdock);
  }
  const { version: _version, ...rest } = query ?? {};
  return getPermDock(app, permdock.subject, {
    ...app.sources(),
    ...rest,
    version: { known: version },
  });
}

/**
 * Binds one better-supabase app to `policy`. Caches are created here, so two
 * definitions never share a version, instance or subject cache. `client()`
 * loads the shared admin client the first time it is called. `.authorizer` and
 * `.next` live here, not on `permdock/app`.
 */
export function definePermDock<
  TUser,
  TPrincipal extends Principal,
  V extends PolicyVocabulary,
  TClient extends object = object,
>(
  policy: Policy<TUser, TPrincipal, V>,
  options: BetterSupabaseDefineOptions<TClient> = {},
): BetterSupabasePermDock<TUser, TPrincipal, V, TClient> {
  const caches = ownedCaches(options);
  const {
    client: load,
    apiKeys,
    subject: subjectOptions,
    api,
    sources: given,
    clients,
    customRolesRead,
    maxStaleMs: _maxStaleMs,
    cache: _cache,
    onSourceCall,
    ...appOptions
  } = options;
  const effectiveSubjectOptions: SupabaseSubjectOptions | undefined =
    clients === undefined
      ? subjectOptions
      : { ...subjectOptions, clients: subjectOptions?.clients ?? clients };
  const permdockForSubject: BetterSupabaseSubjectOptions | undefined =
    effectiveSubjectOptions === undefined && apiKeys === undefined
      ? undefined
      : {
          ...effectiveSubjectOptions,
          ...(apiKeys === undefined ? {} : { apiKeys }),
        };
  let pending: Promise<TClient> | undefined;
  const loaded = (): Promise<TClient> => {
    if (load === undefined) {
      throw new TypeError(
        "PermDock: client() needs the client option of definePermDock",
      );
    }
    pending ??= Promise.resolve(load());
    return pending;
  };
  const sourceOptions = {
    ...(api === undefined ? {} : { api }),
    ...(customRolesRead === undefined ? {} : { customRolesRead }),
    ...(onSourceCall === undefined ? {} : { onSourceCall }),
  };
  const lazy =
    load !== undefined &&
    given === undefined &&
    appOptions.memberships === undefined &&
    appOptions.customRoles === undefined
      ? lazySupabaseSources(policy, caches, loaded, sourceOptions)
      : undefined;
  const app = defineApp(policy, {
    ...appOptions,
    ...(lazy === undefined
      ? {}
      : { memberships: lazy.memberships, customRoles: lazy.customRoles }),
    versions: caches.versions,
    instances: caches.instances,
    subjects: caches.subjects,
    sources: given ?? supabaseClientSources(policy, caches, sourceOptions),
  });
  const dock: PermDockFor<V> = permdockFor({
    policy: app,
    versions: caches.versions,
    instances: caches.instances,
    subjects: caches.subjects,
    ...(permdockForSubject === undefined
      ? {}
      : { subject: permdockForSubject }),
  });
  const made = (extra?: AuthorizerExtra<V>): ReturnType<typeof authorizer<V>> =>
    authorizer({ policy: app, permdockFor: dock, ...extra });
  const members = {
    client: loaded,
    fromClaims: (
      claims: Readonly<Record<string, unknown>> | null,
      query?: BetterSupabaseQuery,
    ): Promise<PermDock<V>> => {
      const { version: _version, ...rest } = query ?? {};
      return app
        .getPermDock(subjectFromSupabase(claims, effectiveSubjectOptions), rest)
        .then((permdock) => withVersion(app, permdock, query));
    },
    fromClient: async (
      client: SupabaseClaimsClient,
      query?: PermDockQuery,
    ): Promise<PermDock<V>> =>
      app.getPermDock(
        await subjectFromSupabaseClient(client, effectiveSubjectOptions),
        query,
      ),
    server: (input: BetterSupabaseServerInput): Promise<PermDock<V>> => {
      if (input.operations !== undefined && !isRecord(input.operations)) {
        throw new TypeError("PermDock: server operations must be an object");
      }
      const query = input.tenant === undefined ? {} : { tenant: input.tenant };
      return app.getPermDock(input.subject, query);
    },
    authorizer: made,
    permdockFor: dock,
    next: (extra?: BetterSupabaseNextOptions<V>): BetterSupabaseNext<V> => {
      const { hooks: hooksExtra, ...authorizerExtra } = extra ?? {};
      const gate = made(authorizerExtra);
      // SAFETY: hooksExtra comes from BetterSupabaseNextOptions<V> which omits policy and permdockFor.
      const hooks = authorizationHooks({
        policy: app,
        permdockFor: dock,
        ...hooksExtra,
      } as AuthorizationHooksOptions<V>);
      return {
        authorization: hooks,
        authorizer: gate,
        versions: caches.versions,
        getSnapshot: async (source, query): Promise<Snapshot> => {
          const permdock = await dock(source, { tenant: query.tenant });
          const built: SnapshotOptions & { readonly signer?: undefined } =
            compact({
              include: query.include,
              omitAssignable: query.omitAssignable,
              omitStatic: query.omitStatic,
            });
          return permdock.snapshot(built);
        },
      };
    },
    getPermissions: <K extends string>(
      input: PermDockForInput,
      checks: Readonly<Record<K, PermissionCheck>>,
      query?: PermDockForQuery | string | null,
    ): Promise<Readonly<Record<K, PermissionState>>> =>
      getPermissions(dock, input, checks, query),
  };
  return withMembers(
    app,
    { ...members, [SUPABASE_OPTIONS]: effectiveSubjectOptions },
    ["fromClaims"],
  );
}
