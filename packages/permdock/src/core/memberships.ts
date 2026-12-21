import type {
  MemberEntry,
  MembershipSource,
  VersionContext,
} from "./interfaces.ts";
import type { Membership } from "./subject.ts";
import type { VersionCache } from "./version-cache.ts";

import { byCodePoint } from "./compare.ts";
import { isThenable } from "./thenable.ts";
import { instantAt, nowSeconds } from "./time.ts";

/** What a version read answers: a number, unknown, or either later. */
type VersionRead = number | undefined | Promise<number | undefined>;

/** Two memberships are the same row when everything but `roles` matches. */
function identity(membership: Membership): string {
  const within = Object.entries(membership.within ?? {}).toSorted(([a], [b]) =>
    byCodePoint(a, b),
  );
  return JSON.stringify([
    membership.scope ?? null,
    membership.id ?? null,
    within,
    membership.on ?? null,
    membership.via ?? null,
    membership.expiresAt ?? null,
    membership.grantedBy ?? null,
    membership.reason ?? null,
    membership.member?.group ?? null,
    [...(membership.eligible ?? [])].toSorted(),
    membership.managedBy ?? null,
    [...(membership.entitlements ?? [])].toSorted(),
    [...(membership.plans ?? [])].toSorted(),
    membership.keep === undefined ? null : [...membership.keep].toSorted(),
  ]);
}

/**
 * Merges memberships from several sources: entries naming the same instance
 * with the same `via`, expiry, owner and seats become one entry with the union
 * of their roles. Entries that differ in any of those stay separate, so a staff
 * role and a contact role in one instance keep their own `via`.
 */
export function mergeMemberships(
  lists: readonly (readonly Membership[])[],
): Membership[] {
  const merged = new Map<string, Membership>();
  for (const list of lists) {
    for (const membership of list) {
      const key = identity(membership);
      const found = merged.get(key);
      merged.set(
        key,
        found === undefined
          ? membership
          : {
              ...found,
              roles: [...new Set([...found.roles, ...membership.roles])],
            },
      );
    }
  }
  return [...merged.values()];
}

function all<T>(
  values: readonly (T | Promise<T>)[],
): readonly T[] | Promise<readonly T[]> {
  // SAFETY: the second branch runs only when no value is a thenable, so each one is a T.
  return values.some((value) => isThenable(value))
    ? Promise.all(values)
    : (values as readonly T[]);
}

function then<T, R>(
  value: T | Promise<T>,
  map: (resolved: T) => R,
): R | Promise<R> {
  return isThenable(value) ? Promise.resolve(value).then(map) : map(value);
}

/**
 * One `MembershipSource` over several: memberships are merged and
 * de-duplicated, `list` concatenates the sources that can list, and `version`
 * is the highest version any source reports. A source that throws makes the
 * whole lookup throw, which the subject resolver turns into no memberships.
 */
export function composeMemberships(
  sources: readonly MembershipSource[],
): MembershipSource {
  const listing = sources.filter((source) => source.list !== undefined);
  const versioned = sources.filter((source) => source.version !== undefined);
  const used = sources.filter((source) => source.lastUsed !== undefined);
  const rolesVersioned = sources.filter(
    (source) => source.customRolesVersion !== undefined,
  );
  const rolesReaders = sources.filter(
    (source) => source.globalRolesFor !== undefined,
  );
  return {
    ...(rolesReaders.length === 0
      ? {}
      : {
          globalRolesFor(
            principal,
            context,
          ): readonly string[] | Promise<readonly string[]> {
            return then(
              all(
                rolesReaders.map(
                  (source) => source.globalRolesFor?.(principal, context) ?? [],
                ),
              ),
              (lists) => [...new Set(lists.flat())],
            );
          },
        }),
    membershipsFor(principal, options): Membership[] | Promise<Membership[]> {
      return then(
        all(sources.map((source) => source.membershipsFor(principal, options))),
        (lists) => mergeMemberships(lists),
      );
    },
    ...(listing.length === 0
      ? {}
      : {
          list(query): MemberEntry[] | Promise<MemberEntry[]> {
            return then(
              all(listing.map((source) => source.list?.(query) ?? [])),
              (lists) => {
                const seen = new Map<string, MemberEntry>();
                for (const entry of lists.flat()) {
                  const key = `${entry.principal.id}\u0000${identity(entry.membership)}`;
                  const found = seen.get(key);
                  seen.set(
                    key,
                    found === undefined
                      ? entry
                      : {
                          principal: entry.principal,
                          membership: {
                            ...found.membership,
                            roles: [
                              ...new Set([
                                ...found.membership.roles,
                                ...entry.membership.roles,
                              ]),
                            ],
                          },
                        },
                  );
                }
                return [...seen.values()];
              },
            );
          },
        }),
    ...(used.length === 0
      ? {}
      : {
          lastUsed(
            query,
          ):
            | ReadonlyMap<string, number>
            | Promise<ReadonlyMap<string, number>> {
            return then(
              all(
                used.map(
                  (source) =>
                    source.lastUsed?.(query) ?? new Map<never, never>(),
                ),
              ),
              (readings) => {
                const latest = new Map<string, number>();
                for (const reading of readings) {
                  if (!(reading instanceof Map)) {
                    continue;
                  }
                  for (const id of query.principals) {
                    const at: unknown = reading.get(id);
                    if (
                      typeof at === "number" &&
                      at >= 0 &&
                      at >= (latest.get(id) ?? 0)
                    ) {
                      latest.set(id, at);
                    }
                  }
                }
                return latest;
              },
            );
          },
        }),
    ...(rolesVersioned.length === 0
      ? {}
      : {
          customRolesVersion(query, context): VersionRead {
            return then(
              all(
                rolesVersioned.map((source) =>
                  source.customRolesVersion?.(query, context),
                ),
              ),
              (versions) => {
                const known = versions.filter(
                  (value): value is number =>
                    typeof value === "number" && Number.isFinite(value),
                );
                return known.length === 0 ? undefined : Math.max(...known);
              },
            );
          },
        }),
    ...(versioned.length === 0
      ? {}
      : {
          version(principal, context): VersionRead {
            return then(
              all(
                versioned.map((source) => source.version?.(principal, context)),
              ),
              (versions) => {
                const known = versions.filter(
                  (value): value is number =>
                    typeof value === "number" && Number.isFinite(value),
                );
                return known.length === 0 ? undefined : Math.max(...known);
              },
            );
          },
        }),
  };
}

/** A single source, or several composed. */
export function asMembershipSource(
  input: MembershipSource | readonly MembershipSource[],
): MembershipSource {
  // SAFETY: Array.isArray does not narrow a readonly array out of the union; not an array here.
  return Array.isArray(input)
    ? composeMemberships(input)
    : (input as MembershipSource);
}

function isClaimedVersion(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/**
 * Trust the memberships the verified token carries, and read `source` only when
 * the token marks them truncated. With `version`, a token minted before the
 * latest membership change is stale for the policy's `fresh` permissions, or
 * with `onStale: 'reread'` has its memberships read from `source` instead. With
 * `versions`, an instance with intent `read` or `database-write` takes the
 * version, and the custom-role version of its tenant, from that process-wide
 * cache, so concurrent instances share one read; a token's `authz_ver` seeds it
 * dated by `iat`, so a token issued within its `maxStaleMs` needs none. Intent
 * `write` always reads. With `staleTokens: 'refused-by-database'`, an instance
 * with intent `write` or `database-write` reads neither version: it takes the
 * token's own `authz_ver` and `custom_roles_ver` claims, because the database
 * refuses a request whose token is behind (`supabase.hook.staleTokens:
 * 'refuse'`). A token without the claim is read as before.
 */
export function claimsFirst(
  source: MembershipSource | readonly MembershipSource[],
  options: {
    readonly version?: MembershipSource["version"];
    readonly onStale?: "deny" | "reread";
    readonly versions?: VersionCache;
    readonly staleTokens?: "check" | "refused-by-database";
  } = {},
): MembershipSource {
  const inner = asMembershipSource(source);
  const read = options.version ?? inner.version?.bind(inner);
  const versions = options.versions;
  const cached: MembershipSource["version"] =
    read === undefined
      ? undefined
      : versions === undefined
        ? (principal, context): VersionRead => read(principal, context)
        : (principal, context): VersionRead => {
            const live =
              context?.intent !== "read" &&
              context?.intent !== "database-write";
            if (!live && typeof principal.authzVersion === "number") {
              versions.seed(
                principal.id,
                principal.authzVersion,
                instantAt(principal.issuedAt ?? 0),
              );
            }
            return versions.current(principal, () => read(principal, context), {
              live,
            });
          };
  const refused = (context: VersionContext | undefined): boolean =>
    options.staleTokens === "refused-by-database" &&
    (context?.intent === "write" || context?.intent === "database-write");
  const version: MembershipSource["version"] =
    cached === undefined
      ? undefined
      : (principal, context): VersionRead =>
          refused(context) && isClaimedVersion(principal.authzVersion)
            ? principal.authzVersion
            : cached(principal, context);
  return {
    membershipsFor: (principal, query) =>
      inner.membershipsFor(principal, query),
    ...(inner.list === undefined
      ? {}
      : { list: (query) => inner.list?.(query) ?? [] }),
    ...(inner.lastUsed === undefined
      ? {}
      : { lastUsed: (query) => inner.lastUsed?.(query) ?? new Map() }),
    ...(version === undefined ? {} : { version }),
    ...(inner.customRolesVersion === undefined
      ? {}
      : {
          customRolesVersion: (query, context) =>
            refused(context) && isClaimedVersion(query.claimed)
              ? query.claimed
              : versions === undefined
                ? inner.customRolesVersion?.(query, context)
                : versions.current(
                    { id: `custom-roles:${query.tenant}` },
                    () => inner.customRolesVersion?.(query, context),
                    {
                      live:
                        context?.intent !== "read" &&
                        context?.intent !== "database-write",
                    },
                  ),
        }),
    ...(inner.globalRolesFor === undefined
      ? {}
      : {
          globalRolesFor: (principal, context) =>
            inner.globalRolesFor?.(principal, context) ?? [],
        }),
    ...(options.onStale === "reread" ? { onStale: "reread" as const } : {}),
    claimsFirst: true,
  };
}

/**
 * Whether the identity provider owns `membership`: the application must not
 * add, change or remove it.
 */
export function isExternallyManaged(membership: Membership): boolean {
  return membership.managedBy === "idp";
}

/**
 * How many principals hold `role` in one scope instance now, from the source's
 * member list (`MembershipSource.list`): live memberships of exactly that scope
 * and instance, each principal counted once. The `holders` a `decideRoleChange`
 * with `min`, `max` or `transferOnly` needs. `undefined` when the source cannot
 * list or the read fails, which that check denies.
 */
export async function countHolders(
  source: MembershipSource | readonly MembershipSource[],
  query: {
    readonly scope: string;
    readonly id: string;
    readonly role: string | { readonly key: string };
  },
): Promise<number | undefined> {
  const composed = asMembershipSource(source);
  if (composed.list === undefined) {
    return undefined;
  }
  const role = typeof query.role === "string" ? query.role : query.role.key;
  try {
    const entries = await composed.list({ scope: query.scope, id: query.id });
    const now = nowSeconds();
    const holders = new Set<string>();
    for (const entry of entries) {
      const membership = entry.membership;
      if (
        membership.scope === query.scope &&
        membership.id === query.id &&
        membership.roles.includes(role) &&
        (membership.expiresAt === undefined || membership.expiresAt > now)
      ) {
        holders.add(entry.principal.id);
      }
    }
    return holders.size;
  } catch {
    return undefined;
  }
}
