import type { AppDataSchema } from "./app-data.ts";
import type { AuthEvent } from "./event-types.ts";
import type { RolesVersionCheck } from "./freshness.ts";
import type {
  MembershipSource,
  SourceMemo,
  VersionContext,
} from "./interfaces.ts";
import type { PermDockOptions } from "./permdock.ts";
import type { Policy } from "./policy-types.ts";
import type {
  Actor,
  Delegation,
  Membership,
  Principal,
  Subject,
} from "./subject.ts";

import { readAppData } from "./app-data.ts";
import { compact } from "./compact.ts";
import { contactMemberships, isContact } from "./contact.ts";
import { sanitizeContext } from "./fields.ts";
import { freezeCopy } from "./freeze.ts";
import { rereadStale, staleness, versionQuery } from "./freshness.ts";
import { asMembershipSource } from "./memberships.ts";
import { expandOAuthScopes } from "./oauth-scopes.ts";
import { policyX } from "./policy-fingerprint.ts";
import { applyRoleKinds } from "./role-rank.ts";
import { normalizeMemberships, scopeList, tenantOf } from "./scopes.ts";
import { sourceMemo } from "./source-memo.ts";
import { sourceName } from "./source-name.ts";
import { anonymousSubject, isSubject } from "./subject.ts";
import { supportTenantOf } from "./support-tenant.ts";
import { resolveActiveTenant } from "./tenancy.ts";
import { isThenable } from "./thenable.ts";
import { applyDefaultPlans } from "./vocabulary.ts";

/**
 * The tenant a user API key holds its owner to (`Credential.tenant`): only the
 * memberships inside it count, and no global role.
 */
function heldTenantOf(principal: Principal): string | undefined {
  const credential: unknown = principal["credential"];
  if (
    credential === null ||
    typeof credential !== "object" ||
    !Object.hasOwn(credential, "tenant") ||
    !Object.hasOwn(credential, "kind")
  ) {
    return undefined;
  }
  // SAFETY: credential is a non-null object whose own kind and tenant are checked below.
  const record = credential as {
    readonly kind: unknown;
    readonly tenant: unknown;
  };
  return record.kind === "user" &&
    typeof record.tenant === "string" &&
    record.tenant !== ""
    ? record.tenant
    : undefined;
}

/** A token role the policy does not declare. A custom role is one. */
export function undeclaredRole(
  policy: { readonly roles: readonly { readonly name: string }[] },
  principal: Principal,
): boolean {
  const declared = new Set(policy.roles.map((binding) => binding.name));
  return [
    ...(principal.roles ?? []),
    ...(principal.memberships ?? []).flatMap((membership) => membership.roles),
  ].some((name) => name !== "" && !declared.has(name));
}

function isVersion(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/**
 * The tenant's custom-role version a token that holds a custom role is checked
 * against.
 */
function rolesCheckOf(
  source: MembershipSource,
  principal: Principal,
  tenant: string,
  context: VersionContext,
  known: number | undefined,
): RolesVersionCheck | undefined {
  const claimed = principal.customRolesVersion;
  if (typeof claimed !== "number") {
    return undefined;
  }
  return {
    claimed,
    read: () =>
      isVersion(known)
        ? known
        : source.customRolesVersion?.(
            { id: principal.id, tenant, claimed },
            context,
          ),
  };
}

/**
 * A claims-first source reading a truncated token's subject learns the user
 * version and the tenant's custom-role version first, so a source that caches
 * subjects keys the read by them instead of reading the database every time. A
 * version that cannot be read changes nothing: the read follows either way.
 */
function primeVersions(
  source: MembershipSource,
  principal: Principal,
  issuedAt: number | undefined,
  options: PermDockOptions,
  memo: SourceMemo,
): Promise<unknown> | undefined {
  if (source.claimsFirst !== true) {
    return undefined;
  }
  const context: VersionContext = compact({
    memo,
    intent: options.intent ?? "write",
    signal: options.signal,
  });
  const reads: unknown[] = [];
  try {
    reads.push(source.version?.(versionQuery(principal, issuedAt), context));
    if (options.tenant !== undefined) {
      reads.push(
        source.customRolesVersion?.(
          compact({
            id: principal.id,
            tenant: options.tenant,
            claimed:
              options.tenant === principal.tenant
                ? principal.customRolesVersion
                : undefined,
          }),
          context,
        ),
      );
    }
  } catch {
    return undefined;
  }
  return reads.some((read) => isThenable(read))
    ? Promise.allSettled(reads)
    : undefined;
}

function outsideHeld(
  held: string | undefined,
  options: PermDockOptions,
): boolean {
  return (
    held !== undefined &&
    options.tenant !== undefined &&
    options.tenant !== held
  );
}

function assemblePrincipal(
  policy: Policy,
  user: unknown,
  options: PermDockOptions,
  auth: AuthEvent[],
  memo: SourceMemo,
): {
  readonly principal: Principal | null;
  readonly context:
    | Readonly<Record<string, unknown>>
    | Promise<Readonly<Record<string, unknown>>>;
  readonly actor: Actor | undefined;
  readonly delegation: Delegation | undefined;
  readonly session: string | undefined;
  readonly expiresAt: number | undefined;
  readonly issuedAt: number | undefined;
  readonly memberships: readonly Membership[] | Promise<readonly Membership[]>;
  /**
   * Global roles a stale-token reread read live; they replace the token's
   * `principal.roles`.
   */
  readonly roles?: readonly string[] | Promise<readonly string[] | undefined>;
  /**
   * The memberships came from a live `MembershipSource` call, not from the
   * token.
   */
  readonly live: boolean;
  readonly stale?: boolean | Promise<boolean>;
  /** The resolver checked the session live; only a `Subject` input carries it. */
  readonly liveSession?: true;
} {
  let principal: Principal | null;
  let context: Readonly<Record<string, unknown>> = {};
  let actor = options.actor;
  let delegation = options.delegation;
  let session = options.session;
  let expiresAt = options.expiresAt;
  let issuedAt: number | undefined;
  let liveSession: true | undefined;
  try {
    if (user === null || user === undefined) {
      // SAFETY: TUser is erased at the policy boundary; getPermDock types user as TUser.
      principal = policy.subject(user as never);
    } else if (isSubject(user)) {
      principal = user.principal;
      context = user.context;
      actor = user.actor ?? actor;
      delegation = user.delegation ?? delegation;
      session = user.session ?? session;
      expiresAt = user.expiresAt ?? expiresAt;
      issuedAt =
        typeof user.issuedAt === "number" && Number.isFinite(user.issuedAt)
          ? user.issuedAt
          : undefined;
      liveSession = user.liveSession === true ? true : undefined;
    } else {
      // SAFETY: TUser is erased at the policy boundary; getPermDock types user as TUser.
      principal = policy.subject(user as never);
    }
  } catch {
    principal = null;
  }
  const contextResult = withRequestContext(
    options.context,
    resolveContext(policy, user, context, auth),
  );
  let memberships: readonly Membership[] | Promise<readonly Membership[]> =
    principal?.memberships ?? [];
  let live = false;
  const source =
    options.memberships === undefined
      ? undefined
      : asMembershipSource(options.memberships);
  const fromClaims =
    source?.claimsFirst === true &&
    principal?.memberships !== undefined &&
    principal.membershipsTruncated !== true;
  const read = (
    from: MembershipSource,
    of: Principal,
  ): readonly Membership[] | Promise<readonly Membership[]> => {
    try {
      return from.membershipsFor(
        compact({ id: of.id, kind: of.kind }),
        compact({
          tenant: options.tenant,
          memo,
          signal: options.signal,
          reason:
            from.claimsFirst === true
              ? of.membershipsTruncated === true
                ? "truncated"
                : "stale"
              : undefined,
        }),
      );
    } catch {
      auth.push({
        reason: "source-threw",
        source: "memberships",
        ...sourceName(source),
      });
      return [];
    }
  };
  const holdsCustom =
    principal !== null && fromClaims && undeclaredRole(policy, principal);
  const rolesCheck =
    principal !== null &&
    holdsCustom &&
    source?.customRolesVersion !== undefined &&
    typeof principal.customRolesVersion === "number" &&
    principal.tenant !== undefined &&
    (options.tenant === undefined || options.tenant === principal.tenant)
      ? rolesCheckOf(
          source,
          principal,
          principal.tenant,
          compact({
            memo,
            intent: options.intent ?? "write",
            signal: options.signal,
          }),
          options.version?.customRoles,
        )
      : undefined;
  const forced = holdsCustom && rolesCheck === undefined;
  let stale: boolean | Promise<boolean> | undefined;
  let roles:
    | readonly string[]
    | Promise<readonly string[] | undefined>
    | undefined;
  if (principal !== null && source !== undefined && !fromClaims) {
    live = true;
    const primed = primeVersions(source, principal, issuedAt, options, memo);
    memberships =
      primed === undefined
        ? read(source, principal)
        : primed.then(() => read(source, principal));
  } else if (
    principal?.memberships !== undefined &&
    fromClaims &&
    source.onStale === "reread" &&
    (source.version !== undefined || forced)
  ) {
    const reread = rereadStale(
      source,
      principal,
      issuedAt,
      compact({
        memo,
        intent: options.intent ?? "write",
        signal: options.signal,
      }),
      () => read(source, principal),
      auth,
      source.globalRolesFor === undefined
        ? undefined
        : (): readonly string[] | Promise<readonly string[]> =>
            source.globalRolesFor?.(
              compact({ id: principal.id, kind: principal.kind }),
              compact({ memo, tenant: options.tenant, signal: options.signal }),
            ) ?? [],
      options.version?.known,
      forced,
      rolesCheck,
    );
    memberships = reread.memberships;
    stale = reread.stale;
    roles = reread.roles;
  }
  return compact({
    principal,
    roles,
    context: contextResult,
    actor,
    delegation: expandOAuthScopes(policy, delegation),
    session,
    expiresAt,
    issuedAt,
    memberships,
    live,
    stale,
    liveSession: principal === null ? undefined : liveSession,
  });
}

function finishSubject(
  policy: Policy,
  assembled: ReturnType<typeof assemblePrincipal>,
  context: Readonly<Record<string, unknown>>,
  input: readonly Membership[],
  options: PermDockOptions,
  extra: {
    readonly stale: boolean;
    readonly plans: readonly string[];
    readonly auth: AuthEvent[];
  },
): Subject {
  if (assembled.principal === null) {
    return freezeCopy(
      compact<Subject>({
        ...anonymousSubject(context),
        actor: assembled.actor,
        delegation: assembled.delegation,
        session: assembled.session,
        expiresAt: assembled.expiresAt,
        issuedAt: assembled.issuedAt,
      }),
    );
  }
  const scopes = scopeList(policy.scopes);
  const held = heldTenantOf(assembled.principal);
  const supportBound = supportTenantOf(assembled.actor);
  const bound = supportBound ?? held;
  const contact = isContact(assembled.principal);
  const normalized = checkMembershipX(
    normalizeMemberships(input, scopes),
    policyX(policy)?.membership,
    extra.auth,
  );
  const kinds = applyRoleKinds(
    policy,
    contact ? [] : assembled.principal.roles,
    contact ? contactMemberships(normalized) : normalized,
  );
  const roles = bound === undefined ? kinds.roles : [];
  const rootScopeName = scopes[0]?.name;
  const declaredPlans = policy.vocabulary.plans;
  const rawMemberships =
    bound === undefined
      ? kinds.memberships
      : outsideHeld(bound, options)
        ? []
        : kinds.memberships.filter(
            (membership) => tenantOf(membership, scopes) === bound,
          );
  const memberships =
    contact || declaredPlans === undefined || rootScopeName === undefined
      ? rawMemberships
      : rawMemberships.map((membership) => {
          if (!("scope" in membership) || membership.scope !== rootScopeName) {
            return membership;
          }
          const expanded = applyDefaultPlans(
            membership.plans ?? [],
            declaredPlans,
          );
          if (
            expanded.length === (membership.plans?.length ?? 0) &&
            expanded.every((plan) => membership.plans?.includes(plan) === true)
          ) {
            return membership;
          }
          return { ...membership, plans: expanded };
        });
  const basePlans = contact
    ? []
    : [...new Set([...(assembled.principal.plans ?? []), ...extra.plans])];
  const plans =
    !contact && rootScopeName === undefined
      ? applyDefaultPlans(basePlans, declaredPlans)
      : basePlans;
  const activeTenant = contact
    ? undefined
    : supportBound === undefined
      ? activeTenantOf(policy, assembled, memberships, options)
      : activeTenantOf(
          policy,
          assembled,
          memberships,
          options.tenant === undefined
            ? { ...options, tenant: supportBound }
            : options,
        );
  const liveMembershipsLoaded =
    assembled.live &&
    !extra.auth.some(
      (event) =>
        event.source === "memberships" && event.reason === "source-threw",
    );
  return freezeCopy(
    compact<Subject>({
      principal: compact<Principal>({
        ...assembled.principal,
        ...(liveMembershipsLoaded ? { membershipsTruncated: undefined } : {}),
        roles,
        memberships,
        plans:
          plans.length > 0
            ? plans
            : contact
              ? undefined
              : assembled.principal.plans,
        tenant: activeTenant,
        unheldTenant:
          activeTenant === undefined
            ? (options.tenant ?? supportBound)
            : undefined,
      }),
      actor: assembled.actor,
      delegation: assembled.delegation,
      context,
      session: assembled.session,
      expiresAt: assembled.expiresAt,
      issuedAt: assembled.issuedAt,
      stale: extra.stale ? (true as const) : undefined,
      liveSession: assembled.liveSession,
    }),
  );
}

/**
 * Runs the policy's membership schema over each `x`; an invalid one is dropped
 * and reported, never the membership.
 */
function checkMembershipX(
  memberships: readonly Membership[],
  schema: AppDataSchema<unknown> | undefined,
  auth: AuthEvent[],
): readonly Membership[] {
  if (schema === undefined) {
    return memberships;
  }
  let dropped = false;
  const checked = memberships.map((membership) => {
    if (membership.x === undefined) {
      return membership;
    }
    const x = readAppData(schema, membership.x);
    if (x === undefined) {
      dropped = true;
      const { x: _dropped, ...rest } = membership;
      return Object.freeze(rest);
    }
    return Object.freeze({ ...membership, x: freezeCopy(x) });
  });
  if (dropped) {
    auth.push({ reason: "schema", source: "memberships", cause: "x" });
  }
  return checked;
}

function activeTenantOf(
  policy: Policy,
  assembled: ReturnType<typeof assemblePrincipal>,
  memberships: readonly Membership[],
  options: PermDockOptions,
): string | undefined {
  if (assembled.principal === null) {
    return undefined;
  }
  const held = heldTenantOf(assembled.principal);
  if (held !== undefined) {
    return outsideHeld(held, options) ? undefined : held;
  }
  return resolveActiveTenant(
    { ...assembled.principal, memberships },
    options.tenant ?? assembled.principal.tenant,
    scopeList(policy.scopes),
  );
}

function settle<T>(
  value: T | Promise<T>,
  fallback: T,
  onError: () => void,
): T | Promise<T> {
  if (isThenable(value)) {
    return Promise.resolve(value).catch(() => {
      onError();
      return fallback;
    });
  }
  return value;
}

function cleanNames(list: unknown): readonly string[] {
  return Array.isArray(list)
    ? list.filter(
        (item): item is string => typeof item === "string" && item !== "",
      )
    : [];
}

function entitlementsOf(
  assembled: ReturnType<typeof assemblePrincipal>,
  tenant: string | undefined,
  options: PermDockOptions,
  auth: AuthEvent[],
): readonly string[] | Promise<readonly string[]> {
  const source = options.entitlements;
  if (
    source === undefined ||
    assembled.principal === null ||
    outsideHeld(heldTenantOf(assembled.principal), options)
  ) {
    return [];
  }
  try {
    const found = source.entitlementsFor(
      { id: assembled.principal.id },
      compact({ tenant }),
    );
    return isThenable(found)
      ? settle(Promise.resolve(found).then(cleanNames), [], () => {
          auth.push({ reason: "source-threw", source: "entitlements" });
        })
      : cleanNames(found);
  } catch {
    auth.push({ reason: "source-threw", source: "entitlements" });
    return [];
  }
}

function resolveContext(
  policy: Policy,
  user: unknown,
  fallback: Readonly<Record<string, unknown>>,
  auth: AuthEvent[],
):
  | Readonly<Record<string, unknown>>
  | Promise<Readonly<Record<string, unknown>>> {
  if (policy.context === undefined) {
    return sanitizeContext(fallback);
  }
  try {
    // SAFETY: TUser is erased at the policy boundary; getPermDock types user as TUser.
    const loaded = policy.context(user as never);
    if (isThenable(loaded)) {
      return loaded.then(
        (value) => sanitizeContext(value),
        () => {
          auth.push({ reason: "source-threw", source: "context" });
          return {};
        },
      );
    }
    return sanitizeContext(loaded);
  } catch {
    auth.push({ reason: "source-threw", source: "context" });
    return {};
  }
}

function withRequestContext(
  request: Readonly<Record<string, unknown>> | undefined,
  resolved:
    | Readonly<Record<string, unknown>>
    | Promise<Readonly<Record<string, unknown>>>,
):
  | Readonly<Record<string, unknown>>
  | Promise<Readonly<Record<string, unknown>>> {
  if (request === undefined) {
    return resolved;
  }
  const base = sanitizeContext(request);
  return isThenable(resolved)
    ? resolved.then((value) => ({ ...base, ...value }))
    : { ...base, ...resolved };
}

export function resolveSubject(
  policy: Policy,
  user: unknown,
  options: PermDockOptions,
  auth: AuthEvent[],
  memo: SourceMemo = sourceMemo(),
): Subject | Promise<Subject> {
  const first = assemblePrincipal(policy, user, options, auth, memo);
  const apply = (
    roles: readonly string[] | undefined,
  ): Subject | Promise<Subject> =>
    resolveAssembled(
      policy,
      roles === undefined || first.principal === null
        ? first
        : { ...first, principal: { ...first.principal, roles } },
      options,
      auth,
      memo,
    );
  return isThenable(first.roles)
    ? Promise.resolve(first.roles).then(apply)
    : apply(first.roles);
}

function resolveAssembled(
  policy: Policy,
  assembled: ReturnType<typeof assemblePrincipal>,
  options: PermDockOptions,
  auth: AuthEvent[],
  memo: SourceMemo,
): Subject | Promise<Subject> {
  const memberships = settle(assembled.memberships, [], () => {
    auth.push({ reason: "source-threw", source: "memberships" });
  });
  const stale = staleness(
    policy,
    assembled.principal,
    options.memberships === undefined
      ? undefined
      : asMembershipSource(options.memberships),
    {
      live: assembled.live,
      stale: assembled.stale,
      issuedAt: assembled.issuedAt,
      context: compact({
        memo,
        intent: options.intent ?? "write",
        signal: options.signal,
      }),
      known: options.version?.known,
    },
    auth,
  );
  const withPlans = (
    resolved: readonly Membership[],
  ): readonly string[] | Promise<readonly string[]> =>
    options.entitlements === undefined
      ? []
      : entitlementsOf(
          assembled,
          activeTenantOf(
            policy,
            assembled,
            applyRoleKinds(
              policy,
              assembled.principal?.roles,
              normalizeMemberships(resolved, scopeList(policy.scopes)),
            ).memberships,
            options,
          ),
          options,
          auth,
        );
  if (
    isThenable(assembled.context) ||
    isThenable(memberships) ||
    isThenable(stale)
  ) {
    return Promise.all([
      Promise.resolve(assembled.context),
      Promise.resolve(memberships),
      Promise.resolve(stale),
    ]).then(async ([context, resolved, isStale]) =>
      finishSubject(policy, assembled, context, resolved, options, {
        stale: isStale,
        plans: await withPlans(resolved),
        auth,
      }),
    );
  }
  const plans = withPlans(memberships);
  if (isThenable(plans)) {
    // SAFETY: a thenable context returned above; the closure loses that narrowing.
    return Promise.resolve(plans).then((resolved) =>
      finishSubject(
        policy,
        assembled,
        assembled.context as Readonly<Record<string, unknown>>,
        memberships,
        options,
        { stale, plans: resolved, auth },
      ),
    );
  }
  return finishSubject(
    policy,
    assembled,
    assembled.context,
    memberships,
    options,
    { stale, plans, auth },
  );
}
