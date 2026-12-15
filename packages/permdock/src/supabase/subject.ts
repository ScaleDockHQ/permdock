import type { ClaimPath } from "../core/claims-map.ts";
import type { AuthEvent } from "../core/event-types.ts";
import type { Actor, Delegation, Subject } from "../core/subject.ts";
import type { SupabaseActClaim } from "./claims.ts";
import type {
  SupabaseActor,
  SupabaseActorResult,
  SupabaseDelegation,
  SupabasePrincipal,
  SupabaseSessionLike,
  SupabaseSubjectOptions,
} from "./types.ts";

import { readClaim } from "../core/claims-map.ts";
import { clientNameOf } from "../core/clients.ts";
import { DEFAULT_CLOCK_TOLERANCE_SECONDS } from "../core/clock-tolerance.ts";
import { compact, isRecord } from "../core/compact.ts";
import { authorizationDetailsOf } from "../core/delegation-input.ts";
import { freezeDeep } from "../core/freeze.ts";
import { readMemberships } from "../core/read-memberships.ts";
import { anonymousSubject } from "../core/subject.ts";
import { validateRecord } from "../core/thenable.ts";
import { epochSeconds } from "../core/time.ts";
import { supabaseAssurance } from "./assurance.ts";
import { CUSTOM_ROLES_VERSION_CLAIM, supabaseTenantClaim } from "./budget.ts";
import { IDENTITY_SCOPES } from "./identity-scopes.ts";

/**
 * Claim names Supabase Auth or the OAuth server issues; the hook may not
 * overwrite them.
 */
export const REGISTERED_CLAIMS: ReadonlySet<string> = new Set([
  "sub",
  "role",
  "iss",
  "aud",
  "exp",
  "iat",
  "nbf",
  "aal",
  "amr",
  "acr",
  "session_id",
  "email",
  "phone",
  "is_anonymous",
  "app_metadata",
  "user_metadata",
  "act",
  "client_id",
  "scope",
  "jti",
  "ref",
]);

/**
 * Top-level first, then `app_metadata`. `null` counts as absent: the RBAC hook
 * writes `null` for a user with no role row.
 */
function claimNamed(claims: Record<string, unknown>, name: string): unknown {
  const top = Object.hasOwn(claims, name) ? claims[name] : undefined;
  if (top !== undefined && top !== null) {
    return top;
  }
  const meta = claims["app_metadata"];
  if (isRecord(meta) && Object.hasOwn(meta, name)) {
    return meta[name] ?? undefined;
  }
  return undefined;
}

/**
 * A `ClaimPath`: a name read at the top level, then in `app_metadata`; or a
 * function over the claims.
 */
function claimAt(claims: Record<string, unknown>, path: ClaimPath): unknown {
  return typeof path === "string"
    ? claimNamed(claims, path)
    : readClaim(claims, path);
}

function asRoles(
  value: unknown,
  declared: readonly string[] | undefined,
  keepUndeclared: boolean,
): readonly string[] {
  const raw =
    typeof value === "string"
      ? value === ""
        ? []
        : [value]
      : Array.isArray(value)
        ? value.filter((item): item is string => typeof item === "string")
        : [];
  if (declared === undefined || keepUndeclared) {
    return raw;
  }
  const allowed = new Set(declared);
  return raw.filter((role) => allowed.has(role));
}

/**
 * A `scope` claim or RFC 9396 authorization details. Identity scopes still
 * count: they mark an OAuth client. A session token has neither.
 */
function oauthClientEvidence(claims: Record<string, unknown>): boolean {
  if (Object.hasOwn(claims, "scope")) {
    const scope = claims["scope"];
    const names =
      typeof scope === "string"
        ? scope.split(/\s+/u).filter(Boolean)
        : asStrings(scope);
    if (names.length > 0) {
      return true;
    }
  }
  const details = authorizationDetailsOf(claims);
  return details !== undefined && details.length > 0;
}

function asStrings(value: unknown): readonly string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

/**
 * `claims[plans][tenant]`: only the active tenant's entry, never another
 * tenant's.
 */
function plansFor(
  claims: Record<string, unknown>,
  name: ClaimPath | undefined,
  tenant: string | undefined,
): readonly string[] {
  if (name === undefined || tenant === undefined) {
    return [];
  }
  const byTenant = claimAt(claims, name);
  if (!isRecord(byTenant) || !Object.hasOwn(byTenant, tenant)) {
    return [];
  }
  return asStrings(byTenant[tenant]);
}

const INVALID_CHAIN: SupabaseActorResult = Object.freeze({
  ok: false,
  reason: "invalid-chain",
});
const NO_ACTOR: SupabaseActorResult = Object.freeze({ ok: true });

/** Own entries of one `act` level, with the nested `act` copied the same way. */
function copyAct(level: Record<string, unknown>): SupabaseActClaim {
  const entries = Object.entries(level).map(
    ([key, value]): [string, unknown] => [
      key,
      key === "act" && isRecord(value) ? copyAct(value) : value,
    ],
  );
  // SAFETY: readActor checked that this level and every nested `act` is an object with a non-empty string `sub`.
  return Object.fromEntries(entries) as SupabaseActClaim;
}

function isToolList(value: unknown): value is readonly string[] {
  return (
    Array.isArray(value) &&
    value.every((tool) => typeof tool === "string" && tool !== "")
  );
}

/**
 * The outer `act` level by its `kind`, the marker a support tool writes: none
 * is an OAuth client or agent chain, `support` a support session (with
 * `session_id`), `impersonation` an admin acting as the user, `agent` an agent
 * run with the `tools` it may call (none unless listed), read-only unless
 * `read_only` is `false`. Any other `kind`, a support level without
 * `session_id`, and an agent level with `session_id`, `tools` that are not
 * non-empty strings or a `read_only` that is not a boolean are invalid, as
 * better-supabase reads them.
 */
function actingParty(
  outer: Record<string, unknown>,
  id: string,
): SupabaseActorResult {
  const marked = Object.hasOwn(outer, "kind") ? outer["kind"] : undefined;
  // A level with `session_id` and no `kind` is a support session: issuers that predate `kind` mint them so.
  const kind =
    marked === undefined && Object.hasOwn(outer, "session_id")
      ? "support"
      : marked;
  const chain = copyAct(outer);
  const reason =
    typeof outer["reason"] === "string" ? outer["reason"] : undefined;
  switch (kind) {
    case undefined:
      return freezeDeep({
        ok: true,
        actor: { id, kind: "oauth-client", chain },
      });
    case "support": {
      const session = outer["session_id"];
      const readOnly = Object.hasOwn(outer, "read_only")
        ? outer["read_only"]
        : true;
      const sessionKind = Object.hasOwn(outer, "session_kind")
        ? outer["session_kind"]
        : undefined;
      const tenantId = Object.hasOwn(outer, "tenant_id")
        ? outer["tenant_id"]
        : undefined;
      const grantRef = Object.hasOwn(outer, "grant_ref")
        ? outer["grant_ref"]
        : undefined;
      if (
        typeof session !== "string" ||
        session === "" ||
        typeof readOnly !== "boolean" ||
        (sessionKind !== undefined && typeof sessionKind !== "string") ||
        (tenantId !== undefined && typeof tenantId !== "string") ||
        (grantRef !== undefined && typeof grantRef !== "string")
      ) {
        return INVALID_CHAIN;
      }
      return freezeDeep({
        ok: true,
        actor: compact<SupabaseActor>({
          id,
          kind: "support",
          sessionId: session,
          readOnly,
          reason,
          sessionKind:
            typeof sessionKind === "string" && sessionKind !== ""
              ? sessionKind
              : undefined,
          tenantId:
            typeof tenantId === "string" && tenantId !== ""
              ? tenantId
              : undefined,
          grantRef:
            typeof grantRef === "string" && grantRef !== ""
              ? grantRef
              : undefined,
          chain,
        }),
      });
    }
    case "impersonation":
      return freezeDeep({
        ok: true,
        actor: compact<SupabaseActor>({
          id,
          kind: "impersonation",
          reason,
          chain,
        }),
      });
    case "agent": {
      const toolsClaim = Object.hasOwn(outer, "tools")
        ? outer["tools"]
        : undefined;
      const readOnlyClaim = Object.hasOwn(outer, "read_only")
        ? outer["read_only"]
        : undefined;
      // A missing claim is the least the user can have delegated; `null` is a malformed one.
      const tools = toolsClaim === undefined ? [] : toolsClaim;
      const readOnly = readOnlyClaim === undefined ? true : readOnlyClaim;
      if (
        Object.hasOwn(outer, "session_id") ||
        !isToolList(tools) ||
        typeof readOnly !== "boolean"
      ) {
        return INVALID_CHAIN;
      }
      return freezeDeep({
        ok: true,
        actor: { id, kind: "agent", tools: [...tools], readOnly, chain },
      });
    }
    default:
      return INVALID_CHAIN;
  }
}

function readActor(claims: Record<string, unknown>): SupabaseActorResult {
  if (Object.hasOwn(claims, "act") && claims["act"] !== undefined) {
    let current: unknown = claims["act"];
    while (current !== undefined) {
      const level = isRecord(current) ? current["sub"] : undefined;
      if (!isRecord(current) || typeof level !== "string" || level === "") {
        return INVALID_CHAIN;
      }
      current = Object.hasOwn(current, "act") ? current["act"] : undefined;
    }
    const outer = claims["act"];
    const sub = isRecord(outer) ? outer["sub"] : undefined;
    if (!isRecord(outer) || typeof sub !== "string") {
      return INVALID_CHAIN;
    }
    return actingParty(outer, sub);
  }
  const client = Object.hasOwn(claims, "client_id")
    ? claims["client_id"]
    : undefined;
  if (typeof client === "string" && client !== "") {
    return freezeDeep({
      ok: true,
      actor: { id: client, kind: "oauth-client" },
    });
  }
  return NO_ACTOR;
}

/**
 * Who acts for the user: the outermost `sub` of an RFC 8693 `act` chain (the
 * current actor; nested levels are prior actors, kept on `chain` for audit),
 * else the OAuth `client_id` of a third-party app. The outer level's `kind`
 * names the actor: none is `oauth-client`, `support` a support session,
 * `impersonation` an admin acting as the user. Reads only `act` and
 * `client_id`; the caller applies the role rule first (`anon` and
 * `service_role` are anonymous and carry no actor). An `act` that is not a
 * chain of objects each with a non-empty `sub`, that names another `kind`, or a
 * support level without `session_id`, is `{ ok: false }` and must deny.
 */
export function actorOf(claims: unknown): SupabaseActorResult {
  try {
    return isRecord(claims) ? readActor(claims) : NO_ACTOR;
  } catch {
    return INVALID_CHAIN;
  }
}

/**
 * `auth.getClaims()` checks `exp` and the signature but not `nbf`, so a token
 * that is not valid yet maps to the anonymous subject here, with the clock
 * tolerance of `permdock/jwt`. A non-numeric `nbf` is refused, as jose refuses
 * it. Supabase Auth writes no `nbf`, and the hook may not add one.
 */
function validYet(nbf: unknown): boolean {
  if (nbf === undefined) {
    return true;
  }
  return (
    typeof nbf === "number" &&
    Number.isFinite(nbf) &&
    nbf <= epochSeconds() + DEFAULT_CLOCK_TOLERANCE_SECONDS
  );
}

/**
 * The OAuth `scope` claim (a space-separated string or a list) as `scopes`,
 * without the OpenID Connect identity scopes; `undefined` when none is left.
 */
export function delegationOf(claims: unknown): SupabaseDelegation | undefined {
  try {
    if (!isRecord(claims) || !Object.hasOwn(claims, "scope")) {
      return undefined;
    }
    const scope = claims["scope"];
    const scopes = (
      typeof scope === "string"
        ? scope.split(/\s+/u).filter(Boolean)
        : asStrings(scope)
    ).filter((name) => !IDENTITY_SCOPES.has(name));
    return scopes.length > 0 ? freezeDeep({ scopes }) : undefined;
  } catch {
    return undefined;
  }
}

function subjectDelegation(
  claims: Record<string, unknown>,
  chain: SupabaseActClaim | undefined,
): Delegation | undefined {
  const delegation = compact<Delegation>({
    scopes: delegationOf(claims)?.scopes,
    chain,
  });
  return Object.keys(delegation).length === 0 ? undefined : delegation;
}

function emit(
  options: SupabaseSubjectOptions,
  reason: AuthEvent["reason"],
  cause: string,
): void {
  try {
    options.onAuth?.({ reason, cause, source: "supabase" });
  } catch {
    // A throwing audit hook never changes the subject.
  }
}

function extraClaims(claims: Record<string, unknown>): Record<string, unknown> {
  const extra: Record<string, unknown> = {};
  const meta = claims["app_metadata"];
  if (isRecord(meta)) {
    for (const [key, value] of Object.entries(meta)) {
      extra[key] = value;
    }
  }
  for (const [key, value] of Object.entries(claims)) {
    if (REGISTERED_CLAIMS.has(key) || key === "user_metadata") {
      continue;
    }
    extra[key] = value;
  }
  return extra;
}

function subjectActor(
  actor: SupabaseActor,
  options: SupabaseSubjectOptions,
): Actor {
  switch (actor.kind) {
    case "support":
      return compact<Actor>({
        id: actor.id,
        kind: actor.kind,
        sessionId: actor.sessionId,
        readOnly: actor.readOnly,
        sessionKind: actor.sessionKind,
        tenant: actor.tenantId,
        grantRef: actor.grantRef,
      });
    case "oauth-client":
      return compact<Actor>({
        id: actor.id,
        kind: actor.kind,
        client: clientNameOf(options.clients, actor.id),
      });
    case "impersonation":
      return { id: actor.id, kind: actor.kind };
    case "agent":
      return compact<Actor>({
        id: actor.id,
        kind: actor.kind,
        tools: actor.tools,
        readOnly: actor.readOnly,
      });
    default: {
      const exhaustive: never = actor;
      return exhaustive;
    }
  }
}

function suspendedClaim(value: unknown): readonly string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const ids = value.filter((item): item is string => typeof item === "string");
  return ids.length === 0 ? undefined : ids;
}

function mapClaims(
  claims: Record<string, unknown>,
  options: SupabaseSubjectOptions,
): Subject<SupabasePrincipal> {
  const role = claims["role"];
  if (role === "anon" || role === "service_role") {
    return anonymousSubject();
  }
  const id = claims["sub"];
  if (typeof id !== "string" || id === "") {
    return anonymousSubject();
  }
  const act = readActor(claims);
  if (!act.ok) {
    emit(options, "invalid-token", act.reason);
    return anonymousSubject();
  }
  if (options.anonymousSignIns === "deny" && claims["is_anonymous"] === true) {
    return anonymousSubject();
  }
  const sessionClient =
    act.actor?.kind === "oauth-client" &&
    !Object.hasOwn(claims, "act") &&
    !oauthClientEvidence(claims);
  const actor =
    act.actor === undefined || sessionClient
      ? undefined
      : subjectActor(act.actor, options);
  const roleClaim = options.claims?.roles ?? "user_role";
  const tenantClaim = options.claims?.tenant ?? supabaseTenantClaim;
  const membershipsClaim = options.claims?.memberships ?? "memberships";
  let extra = extraClaims(claims);
  if (options.schema !== undefined) {
    extra = validateRecord(options.schema, extra) ?? {};
  }
  const include = new Set(options.include ?? []);
  const tenantValue = claimAt(claims, tenantClaim);
  const version = claimAt(claims, "authz_ver");
  const rolesVersion = claimAt(claims, CUSTOM_ROLES_VERSION_CLAIM);
  const tenant = typeof tenantValue === "string" ? tenantValue : undefined;
  const { memberships, dropped } = readMemberships(
    claimAt(claims, membershipsClaim),
  );
  if (dropped.length > 0) {
    emit(options, "schema", "membership-dropped");
  }
  const plans = plansFor(claims, options.claims?.plans, tenant);
  const principal = compact<SupabasePrincipal>({
    id,
    // The hook writes principal_kind for rls.contacts.table; a contact only narrows what a user holds.
    kind: claims["principal_kind"] === "contact" ? "contact" : "user",
    roles: asRoles(
      claimAt(claims, roleClaim),
      options.declared,
      options.customRoles !== undefined,
    ),
    tenant,
    plans: plans.length > 0 ? plans : undefined,
    memberships,
    membershipsTruncated:
      claimAt(claims, "memberships_truncated") === true ? true : undefined,
    suspendedIn: suspendedClaim(claimAt(claims, "suspended_in")),
    disabledIn: suspendedClaim(claimAt(claims, "disabled_in")),
    authzVersion:
      typeof version === "number" && Number.isInteger(version)
        ? version
        : undefined,
    customRolesVersion:
      typeof rolesVersion === "number" && Number.isInteger(rolesVersion)
        ? rolesVersion
        : undefined,
    issuer: typeof claims["iss"] === "string" ? claims["iss"] : undefined,
    assurance: supabaseAssurance(claims),
    claims: Object.keys(extra).length === 0 ? undefined : extra,
    email:
      include.has("email") && typeof claims["email"] === "string"
        ? claims["email"]
        : undefined,
    phone:
      include.has("phone") && typeof claims["phone"] === "string"
        ? claims["phone"]
        : undefined,
    is_anonymous:
      include.has("is_anonymous") && typeof claims["is_anonymous"] === "boolean"
        ? claims["is_anonymous"]
        : undefined,
  });
  const session =
    typeof claims["session_id"] === "string" ? claims["session_id"] : undefined;
  const expiresAt =
    typeof claims["exp"] === "number" ? claims["exp"] : undefined;
  const issuedAt =
    typeof claims["iat"] === "number" && Number.isFinite(claims["iat"])
      ? claims["iat"]
      : undefined;
  return freezeDeep(
    compact<Subject<SupabasePrincipal>>({
      principal,
      actor,
      delegation:
        actor !== undefined &&
        (act.actor?.kind === "oauth-client" || act.actor?.kind === "agent")
          ? subjectDelegation(claims, act.actor.chain)
          : undefined,
      context: {},
      session,
      expiresAt,
      issuedAt,
      liveSession:
        options.liveSession === true && session !== undefined
          ? true
          : undefined,
    }),
  );
}

export function subjectFromSupabase(
  claims: unknown,
  options: SupabaseSubjectOptions = {},
): Subject<SupabasePrincipal> {
  try {
    if (!isRecord(claims) || !validYet(claims["nbf"])) {
      return anonymousSubject();
    }
    const rest: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(claims)) {
      if (key === "user_metadata") {
        continue;
      }
      rest[key] = value;
    }
    return mapClaims(rest, options);
  } catch {
    return anonymousSubject();
  }
}

/**
 * A verified session object (`{ kind, claims }`) in, `Subject` out. Only `kind:
 * 'user'` sessions map; `anon`, `service`, `invalid` and anything else are
 * anonymous.
 */
export function subjectFromSupabaseSession(
  session: SupabaseSessionLike | null | undefined,
  options: SupabaseSubjectOptions = {},
): Subject<SupabasePrincipal> {
  try {
    if (session === null || session === undefined || session.kind !== "user") {
      return anonymousSubject();
    }
    return subjectFromSupabase(session.claims, options);
  } catch {
    return anonymousSubject();
  }
}
