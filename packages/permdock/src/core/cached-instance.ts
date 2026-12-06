import type { InstanceCache, InstanceCacheKey } from "./instance-cache.ts";
import type {
  CustomRoleSourceFactory,
  MembershipSource,
  VersionContext,
  VersionQuery,
} from "./interfaces.ts";
import type { PermDockOptions } from "./permdock.ts";
import type { Principal } from "./subject.ts";

import { compact } from "./compact.ts";
import { versionQuery } from "./freshness.ts";
import { asMembershipSource } from "./memberships.ts";
import { undeclaredRole } from "./resolve-subject.ts";
import { sourceMemo } from "./source-memo.ts";
import { isSubject } from "./subject.ts";

/**
 * The part of a policy the key reads: its identity, its subject mapper and its
 * declared roles.
 */
type SubjectMapper = {
  readonly subject: (user: never) => Principal | null;
  readonly roles?: readonly { readonly name: string }[];
};

/** Options that shape an instance by value; the rest by identity. */
const DATA_KEYS: ReadonlySet<string> = new Set([
  "tenant",
  "actor",
  "delegation",
  "session",
  "expiresAt",
  "context",
]);

function principalOf(
  policy: SubjectMapper,
  user: unknown,
): { readonly principal: Principal; readonly issuedAt?: number } | null {
  if (user === null || user === undefined) {
    return null;
  }
  if (isSubject(user)) {
    return user.principal === null
      ? null
      : compact({ principal: user.principal, issuedAt: user.issuedAt });
  }
  try {
    // SAFETY: TUser is erased at the policy boundary; getPermDock types user as TUser.
    const principal = policy.subject(user as never);
    return principal === null ? null : { principal };
  } catch {
    return null;
  }
}

function isVersion(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/**
 * The tenant's custom-role version for a subject that holds a custom role:
 * `undefined` when the version is not part of the key, `null` when it cannot be
 * read, which keeps the instance out of the cache.
 */
async function customRolesVersion(
  policy: SubjectMapper,
  principal: Principal,
  options: PermDockOptions,
  context: VersionContext,
): Promise<number | undefined | null> {
  const tenant = options.tenant ?? principal.tenant;
  if (
    options.memberships === undefined ||
    tenant === undefined ||
    policy.roles === undefined
  ) {
    return undefined;
  }
  const source = asMembershipSource(options.memberships);
  if (
    source.customRolesVersion === undefined ||
    !undeclaredRole({ roles: policy.roles }, principal)
  ) {
    return undefined;
  }
  const known = options.version?.customRoles;
  if (isVersion(known)) {
    return known;
  }
  try {
    const version = await source.customRolesVersion(
      compact({
        id: principal.id,
        tenant,
        claimed:
          tenant === principal.tenant
            ? principal.customRolesVersion
            : undefined,
      }),
      context,
    );
    return isVersion(version) ? version : null;
  } catch {
    return null;
  }
}

/** The principal's authorization version; `undefined` when the read fails. */
async function membershipVersion(
  source: MembershipSource,
  query: VersionQuery,
  context: VersionContext,
): Promise<unknown> {
  try {
    return await source.version?.(query, context);
  } catch {
    return undefined;
  }
}

/**
 * The cache key of an instance, with the options to build it with: the version
 * read for the key is passed on as `version.known`, so the build reads none.
 * `undefined` when the subject or its version is unknown.
 */
async function cacheKey(
  policy: SubjectMapper,
  user: unknown,
  options: PermDockOptions,
): Promise<
  | {
      readonly key: InstanceCacheKey;
      readonly owners: readonly unknown[];
      readonly options: PermDockOptions;
    }
  | undefined
> {
  const resolved = principalOf(policy, user);
  if (resolved === null) {
    return undefined;
  }
  const intent = options.intent ?? "write";
  // One memo for both reads, so a source that batches the reads of one tick
  // (the PostgREST source's `authz_versions_for`) sends them as one call.
  const context: VersionContext = compact({
    intent,
    memo: sourceMemo(),
    signal: options.signal,
  });
  const known = options.version?.known;
  // Both reads start before either is awaited: a write-intent request pays one
  // round trip, not two.
  const [version, rolesVersion] = await Promise.all([
    isVersion(known) || options.memberships === undefined
      ? known
      : membershipVersion(
          asMembershipSource(options.memberships),
          versionQuery(resolved.principal, resolved.issuedAt),
          context,
        ),
    customRolesVersion(policy, resolved.principal, options, context),
  ]);
  if (!isVersion(version) || rolesVersion === null) {
    return undefined;
  }
  const data: Record<string, unknown> = { intent };
  const owners: unknown[] = [policy];
  for (const name of Object.keys(options).toSorted()) {
    const value: unknown = Reflect.get(options, name);
    if (DATA_KEYS.has(name)) {
      data[name] = value;
    } else if (name !== "version" && name !== "intent" && name !== "signal") {
      owners.push(value);
    }
  }
  return {
    key: compact({
      principal: resolved.principal.id,
      version,
      tenant: options.tenant,
      ...(rolesVersion === undefined
        ? {}
        : { customRolesVersion: rolesVersion }),
      intent,
      parts: { user, data },
    }),
    owners,
    options: {
      ...options,
      version: {
        known: version,
        ...(rolesVersion === undefined ? {} : { customRoles: rolesVersion }),
      },
    },
  };
}

function cachedFactory(
  factory: CustomRoleSourceFactory,
  instances: InstanceCache,
  version: number | undefined,
): CustomRoleSourceFactory {
  return (subject) => {
    const source = factory(subject);
    const principal = subject.principal?.id;
    return source === undefined || principal === undefined
      ? source
      : instances.customRoles(source, { owner: factory, principal }, version);
  };
}

function cachedSources(
  options: PermDockOptions,
  instances: InstanceCache,
): PermDockOptions {
  const { customRoles, entitlements } = options;
  const version = options.version?.customRoles;
  return {
    ...options,
    ...(customRoles === undefined
      ? {}
      : {
          customRoles:
            typeof customRoles === "function"
              ? cachedFactory(customRoles, instances, version)
              : instances.customRoles(customRoles, undefined, version),
        }),
    ...(entitlements === undefined
      ? {}
      : { entitlements: instances.entitlements(entitlements) }),
  };
}

/**
 * `create` through `instances`: a subject whose authorization version is known
 * gets the instance built for it at that version, with the cache's custom-role
 * and entitlement memos; a custom-role factory's answers are kept per factory
 * and principal. Any other subject gets a new one.
 */
export async function cachedInstance<T>(
  policy: SubjectMapper,
  user: unknown,
  options: PermDockOptions,
  instances: InstanceCache,
  create: (options: PermDockOptions) => T | Promise<T>,
): Promise<T> {
  const cached = await cacheKey(policy, user, options);
  if (cached === undefined) {
    return create(options);
  }
  return instances.instance(cached.key, cached.owners, () =>
    Promise.resolve(create(cachedSources(cached.options, instances))),
  );
}
