import type { AppCacheOptions } from "../core/app-caches.ts";
import type { InstanceCache } from "../core/instance-cache.ts";
import type {
  CustomRoleSource,
  CustomRoleSourceFactory,
  MembershipSource,
} from "../core/interfaces.ts";
import type { Policy, PolicyVocabulary } from "../core/policy-types.ts";
import type { SubjectCache } from "../core/subject-cache.ts";
import type { Principal } from "../core/subject.ts";
import type { VersionCache } from "../core/version-cache.ts";
import type {
  PostgrestSourcesOptions,
  SupabaseRpcCaller,
} from "./postgrest.ts";

import { appCaches } from "../core/app-caches.ts";
import { compact } from "../core/compact.ts";
import { customRoleSource } from "../core/custom-role-source.ts";
import { instanceCache } from "../core/instance-cache.ts";
import { memorySubjectCache } from "../core/subject-cache.ts";
import { memoryVersionCache } from "../core/version-cache.ts";
import { postgrestSources } from "./postgrest.ts";

export type OwnedCaches = {
  readonly versions: VersionCache;
  readonly instances: InstanceCache;
  readonly subjects: SubjectCache;
};

/**
 * The version, instance and subject caches one definition owns. They are
 * created per call, so two definitions never share a cache. With `cache`, the
 * three are built on its window, which defaults to `maxStaleMs`.
 */
export function ownedCaches(options: {
  readonly maxStaleMs?: number;
  readonly cache?: AppCacheOptions;
  readonly versions?: VersionCache;
  readonly instances?: InstanceCache;
  readonly subjects?: SubjectCache;
}): OwnedCaches {
  if (options.cache !== undefined) {
    return appCaches(
      compact({
        ...options.cache,
        maxStaleMs: options.cache.maxStaleMs ?? options.maxStaleMs,
      }),
      options,
    );
  }
  const stale =
    options.maxStaleMs === undefined ? {} : { maxStaleMs: options.maxStaleMs };
  return {
    versions: options.versions ?? memoryVersionCache(stale),
    instances:
      options.instances ??
      instanceCache(
        options.maxStaleMs === undefined
          ? undefined
          : { maxAgeMs: options.maxStaleMs },
      ),
    subjects: options.subjects ?? memorySubjectCache(stale),
  };
}

export type SupabaseClientSourcesOptions = {
  readonly api?: PostgrestSourcesOptions["api"];
  readonly onSourceCall?: PostgrestSourcesOptions["onSourceCall"];
  /**
   * How custom roles are read from `postgrestSources`. Defaults to `"held"` so
   * only roles held by the subject are read; pass `"all"` to read every custom
   * role in the tenant.
   */
  readonly customRolesRead?: "all" | "held";
};

export type SupabaseBuiltSources = {
  readonly memberships: MembershipSource;
  readonly customRoles: CustomRoleSourceFactory;
  readonly subjects: SubjectCache;
};

/**
 * Builds the default `ClientSources` factory shared by `permdock/supabase` and
 * `permdock/better-supabase` definitions.
 */
export function supabaseClientSources<
  TUser,
  TPrincipal extends Principal,
  V extends PolicyVocabulary,
  TClient extends object = SupabaseRpcCaller,
>(
  policy: Policy<TUser, TPrincipal, V>,
  caches: Pick<OwnedCaches, "subjects">,
  options: SupabaseClientSourcesOptions = {},
): (client: TClient) => SupabaseBuiltSources {
  const { api, onSourceCall, customRolesRead = "held" } = options;
  return (sourceClient: TClient): SupabaseBuiltSources => {
    // SAFETY: the sources factory runs only for a client that reads subject_for, which postgrestSources checks at call time.
    const pg = postgrestSources(sourceClient as never, {
      policy,
      subjects: caches.subjects,
      ...(api === undefined ? {} : { api }),
      ...(onSourceCall === undefined ? {} : { onSourceCall }),
    });
    return {
      memberships: pg.memberships,
      customRoles: (subject): CustomRoleSource | undefined => {
        if (subject.principal === null || subject.principal === undefined) {
          return undefined;
        }
        const raw = pg.customRoles(subject.principal);
        if (customRolesRead === "all") {
          return raw;
        }
        return customRoleSource(
          {
            globalRoles: async () => (await raw.globalRoles?.()) ?? [],
            rolesFor: (tenant) => raw.rolesFor(tenant),
          },
          { policy, read: "held" },
        );
      },
      subjects: caches.subjects,
    };
  };
}

/**
 * Lazy `ClientSources` backed by a `client` loader, so `permdockFor` and
 * `authorizer` can share stable source objects before the admin client is
 * created.
 */
export function lazySupabaseSources<
  TUser,
  TPrincipal extends Principal,
  V extends PolicyVocabulary,
  TClient extends object = SupabaseRpcCaller,
>(
  policy: Policy<TUser, TPrincipal, V>,
  caches: Pick<OwnedCaches, "subjects">,
  load: () => Promise<TClient>,
  options: SupabaseClientSourcesOptions = {},
): SupabaseBuiltSources {
  const build = supabaseClientSources<TUser, TPrincipal, V, TClient>(
    policy,
    caches,
    { ...options, customRolesRead: "all" },
  );
  let pending: Promise<SupabaseBuiltSources> | undefined;
  const loaded = (): Promise<SupabaseBuiltSources> => {
    pending ??= load().then(build);
    return pending;
  };
  return {
    memberships: {
      name: "postgrest",
      claimsFirst: true,
      globalRolesFor: async (principal, context) =>
        (await (
          await loaded()
        ).memberships.globalRolesFor?.(principal, context)) ?? [],
      list: async (query) =>
        (await (await loaded()).memberships.list?.(query)) ?? [],
      membershipsFor: async (principal, query) =>
        (await loaded()).memberships.membershipsFor(principal, query),
      version: async (principal, context) =>
        (await loaded()).memberships.version?.(principal, context),
    },
    customRoles: (subject): CustomRoleSource | undefined => {
      if (subject.principal === null || subject.principal === undefined) {
        return undefined;
      }
      const raw: CustomRoleSource = {
        globalRoles: async (context) =>
          (await (
            await loaded()
          )
            .customRoles(subject)
            ?.globalRoles?.(context)) ?? [],
        rolesFor: async (tenant, context) =>
          (await (
            await loaded()
          )
            .customRoles(subject)
            ?.rolesFor(tenant, context)) ?? [],
      };
      if ((options.customRolesRead ?? "held") === "all") {
        return raw;
      }
      return customRoleSource(raw, { policy, read: "held" });
    },
    subjects: caches.subjects,
  };
}

/**
 * A frozen copy of `app` (same prototype, same own properties, the app symbol
 * included) with `members` added and the properties named in `replaced` dropped
 * first.
 */
export function withMembers<T extends object, M extends object>(
  app: T,
  members: M,
  replaced: readonly string[] = [],
): T & M {
  // SAFETY: getPrototypeOf returns the policy prototype or null, which Object.create accepts.
  const prototype = Object.getPrototypeOf(app) as object | null;
  const descriptors = Object.getOwnPropertyDescriptors(app);
  for (const name of replaced) {
    Reflect.deleteProperty(descriptors, name);
  }
  // SAFETY: the descriptors are the app's own properties, so the copy is that definition plus the members added below.
  const definition = Object.create(prototype, descriptors) as T & M;
  for (const key of Reflect.ownKeys(members)) {
    Object.defineProperty(definition, key, {
      value: Reflect.get(members, key),
    });
  }
  return Object.freeze(definition);
}
