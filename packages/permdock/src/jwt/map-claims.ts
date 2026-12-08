import type { StandardSchemaV1 } from "@standard-schema/spec";

import type { ClaimsMap } from "../core/claims-map.ts";
import type { JwtClaims } from "../core/interfaces.ts";
import type {
  Actor,
  Assurance,
  AuthorizationDetail,
  Binding,
  Delegation,
  GnapAccess,
  Membership,
  Principal,
  VerifiedClaims,
} from "../core/subject.ts";
import type { JwtPrincipal, JwtSubjectOptions } from "./types.ts";

import { readClaim } from "../core/claims-map.ts";
import { clientNameOf } from "../core/clients.ts";
import { compact, isRecord } from "../core/compact.ts";
import { expirySeconds } from "../core/expiry.ts";
import { freezeDeep } from "../core/freeze.ts";
import { isForbiddenKey, readPath } from "../core/paths.ts";
import { anonymousSubject } from "../core/subject.ts";
import { validateRecord } from "../core/thenable.ts";

/** OpenID Connect Core section 5.1: profile data the provider owns. */
const PROFILE_CLAIMS = [
  "name",
  "given_name",
  "family_name",
  "middle_name",
  "nickname",
  "preferred_username",
  "profile",
  "picture",
  "website",
  "email",
  "email_verified",
  "gender",
  "birthdate",
  "zoneinfo",
  "locale",
  "phone_number",
  "phone_number_verified",
  "address",
  "updated_at",
] as const;

const DEFAULT_CLAIMS = {
  id: "sub",
  roles: "roles",
  groups: "groups",
  entitlements: "entitlements",
  session: "sid",
} as const;

function asStringArray(value: unknown): string[] {
  if (typeof value === "string") {
    return value.length === 0 ? [] : value.split(/[,\s]+/u).filter(Boolean);
  }
  if (!Array.isArray(value)) {
    return [];
  }
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === "string") {
      out.push(item);
      continue;
    }
    if (
      item !== null &&
      typeof item === "object" &&
      "value" in item &&
      // SAFETY: item was checked to be a non-null object with a value key above.
      typeof (item as { readonly value?: unknown }).value === "string"
    ) {
      // SAFETY: the condition above checked value to be a string.
      out.push((item as { readonly value: string }).value);
    }
  }
  return out;
}

function kindOf(
  claims: JwtClaims,
  paths: ClaimsMap | undefined,
): Principal["kind"] {
  const kind = paths?.kind;
  if (kind === "workload" || kind === "user" || kind === "service") {
    return kind;
  }
  if (kind !== undefined) {
    const value = readPath(claims, kind);
    if (value === "workload" || value === "user" || value === "service") {
      return value;
    }
  }
  return undefined;
}

function assuranceOf(
  claims: JwtClaims,
  paths: ClaimsMap | undefined,
): Assurance | undefined {
  const configured = paths?.assurance;
  const acrPath =
    typeof configured === "string" ? configured : (configured?.acr ?? "acr");
  const amrPath =
    typeof configured === "string" ? "amr" : (configured?.amr ?? "amr");
  const authTimePath =
    typeof configured === "string"
      ? "auth_time"
      : (configured?.authTime ?? "auth_time");
  const verifiedPath =
    typeof configured === "string"
      ? "verified_claims"
      : (configured?.verified ?? "verified_claims");
  const acr = readPath(claims, acrPath);
  const amr = readPath(claims, amrPath);
  const authTime = readPath(claims, authTimePath);
  const assurance = compact<Assurance>({
    acr: typeof acr === "string" ? acr : undefined,
    amr: Array.isArray(amr)
      ? amr.filter((item): item is string => typeof item === "string")
      : undefined,
    authTime: typeof authTime === "number" ? authTime : undefined,
    verified: verifiedClaimsOf(readPath(claims, verifiedPath)),
  });
  return Object.keys(assurance).length === 0 ? undefined : assurance;
}

function hasForbiddenKey(value: unknown, depth = 0): boolean {
  if (depth > 16) {
    return true;
  }
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenKey(item, depth + 1));
  }
  if (!isRecord(value)) {
    return false;
  }
  return Object.keys(value).some(
    (key) => isForbiddenKey(key) || hasForbiddenKey(value[key], depth + 1),
  );
}

/**
 * `verified_claims` is one object or an array (OIDC4IDA section 5); an entry
 * without `verification.trust_framework` and a `claims` object is dropped.
 */
function verifiedClaimsOf(
  value: unknown,
): readonly VerifiedClaims[] | undefined {
  const entries = Array.isArray(value) ? value : [value];
  const verified = entries.filter(
    (entry): entry is VerifiedClaims =>
      isRecord(entry) &&
      isRecord(entry["verification"]) &&
      typeof entry["verification"]["trust_framework"] === "string" &&
      isRecord(entry["claims"]) &&
      !hasForbiddenKey(entry),
  );
  return verified.length === 0
    ? undefined
    : freezeDeep(
        verified.map((entry) => ({
          verification: entry.verification,
          claims: entry.claims,
        })),
      );
}

function bindingOf(claims: JwtClaims): Binding | undefined {
  const cnf = claims["cnf"];
  if (cnf === null || typeof cnf !== "object" || Array.isArray(cnf)) {
    return undefined;
  }
  // SAFETY: cnf was checked to be a non-array object above; values stay unknown.
  const record = cnf as Record<string, unknown>;
  // SAFETY: jwk is only a non-null object here; it is compared to the proof key by thumbprint.
  const binding = compact<Binding>({
    jkt: typeof record["jkt"] === "string" ? record["jkt"] : undefined,
    "x5t#S256":
      typeof record["x5t#S256"] === "string" ? record["x5t#S256"] : undefined,
    jwk:
      record["jwk"] !== null && typeof record["jwk"] === "object"
        ? (record["jwk"] as Binding["jwk"])
        : undefined,
    kid: typeof record["kid"] === "string" ? record["kid"] : undefined,
  });
  return Object.keys(binding).length === 0 ? undefined : binding;
}

/** Group roles hold in the active tenant; the group itself is only the `via`. */
function membershipsFromGroups(
  groups: readonly string[],
  groupRoles: Readonly<Record<string, readonly string[]>> | undefined,
  tenant: string | undefined,
): Membership[] {
  if (tenant === undefined) {
    return [];
  }
  return groups.map((group) =>
    compact<Membership>({
      scope: "tenant",
      id: tenant,
      roles: groupRoles?.[group] ?? [],
      via: `group:${group}`,
    }),
  );
}

function stringRecord(
  value: unknown,
): Readonly<Record<string, string>> | undefined {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  const out: Record<string, string> = {};
  for (const [key, item] of Object.entries(value)) {
    if (typeof item === "string") {
      out[key] = item;
    }
  }
  return out;
}

function keptKeys(value: unknown): readonly string[] | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!Array.isArray(value)) {
    return [];
  }
  const keys = value.filter(
    (key): key is string => typeof key === "string" && key !== "",
  );
  return keys.length === value.length ? keys : [];
}

function claimExtras(record: Record<string, unknown>): {
  readonly via?: string;
  readonly expiresAt?: number;
  readonly keep?: readonly string[];
} {
  return compact({
    via: typeof record["via"] === "string" ? record["via"] : undefined,
    // An expiry PermDock cannot read is the epoch, already past: fail closed.
    expiresAt:
      record["expiresAt"] === undefined || record["expiresAt"] === null
        ? undefined
        : (expirySeconds(record["expiresAt"]) ?? 0),
    keep: keptKeys(record["keep"]),
  });
}

function membershipsFromClaim(value: unknown): Membership[] {
  if (Array.isArray(value)) {
    return value.flatMap((item) => membershipsFromClaim(item));
  }
  if (value === null || typeof value !== "object") {
    return [];
  }
  // SAFETY: value was checked to be a non-null object above; values stay unknown.
  const record = value as Record<string, unknown>;
  if (typeof record["scope"] === "string" && typeof record["id"] === "string") {
    return [
      compact<Membership>({
        scope: record["scope"],
        id: record["id"],
        within: stringRecord(record["within"]),
        roles: asStringArray(record["roles"]),
        ...claimExtras(record),
      }),
    ];
  }
  if (
    typeof record["tenant"] === "string" ||
    typeof record["org_id"] === "string"
  ) {
    const tenant =
      typeof record["tenant"] === "string"
        ? record["tenant"]
        : String(record["org_id"]);
    const located =
      typeof record["team"] === "string"
        ? { scope: "team", id: record["team"], within: { tenant } }
        : { scope: "tenant", id: tenant };
    return [
      compact<Membership>({
        ...located,
        roles: asStringArray(record["roles"]),
        ...claimExtras(record),
      }),
    ];
  }
  const out: Membership[] = [];
  const byOrganisation = new Map<string, string[]>();
  for (const [tenant, entry] of Object.entries(record)) {
    if (Array.isArray(entry)) {
      out.push(
        compact<Membership>({
          scope: "tenant",
          id: tenant,
          roles: asStringArray(entry),
        }),
      );
      continue;
    }
    if (entry !== null && typeof entry === "object") {
      // SAFETY: entry was checked to be a non-null object on the line above; values stay unknown.
      const nested = entry as Record<string, unknown>;
      if (isRoleToOrganisations(nested)) {
        for (const organisation of Object.keys(nested)) {
          const roles = byOrganisation.get(organisation) ?? [];
          roles.push(tenant);
          byOrganisation.set(organisation, roles);
        }
        continue;
      }
      out.push(
        compact<Membership>({
          scope: "tenant",
          id: tenant,
          roles: asStringArray(nested["roles"] ?? nested),
        }),
      );
    }
  }
  for (const [tenant, roles] of byOrganisation) {
    out.push({ scope: "tenant", id: tenant, roles });
  }
  return out;
}

/**
 * Zitadel's `role -> { orgId: orgDomain }` form: string values and no `roles`
 * key.
 */
function isRoleToOrganisations(value: Record<string, unknown>): boolean {
  const entries = Object.entries(value);
  return (
    entries.length > 0 &&
    !("roles" in value) &&
    entries.every(
      ([key, item]) => typeof item === "string" && !isForbiddenKey(key),
    )
  );
}

type ActorFromAct =
  | { readonly status: "ok"; readonly actor: Actor; readonly chain: unknown }
  | { readonly status: "invalid" }
  | { readonly status: "absent" };

function isActObject(
  value: unknown,
): value is { readonly sub?: unknown; readonly act?: unknown } {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function actorFromAct(
  claims: JwtClaims,
  options: JwtSubjectOptions,
): ActorFromAct {
  const configured = options.actor;
  if (typeof configured === "function") {
    const actor = configured(claims);
    return actor === undefined
      ? { status: "absent" }
      : { status: "ok", actor, chain: claims["act"] };
  }
  if (!Object.hasOwn(claims, "act") || claims["act"] === undefined) {
    return { status: "absent" };
  }
  const act = claims["act"];
  if (!isActObject(act)) {
    return { status: "invalid" };
  }
  let current: unknown = act;
  while (current !== undefined) {
    if (
      !isActObject(current) ||
      typeof current.sub !== "string" ||
      current.sub.length === 0
    ) {
      return { status: "invalid" };
    }
    current = Object.hasOwn(current, "act") ? current.act : undefined;
  }
  if (typeof act.sub !== "string") {
    return { status: "invalid" };
  }
  // SAFETY: act was verified as a non-array object by isActObject above; property values are checked below.
  const record = act as Record<string, unknown>;
  const kind = configured?.kind ?? "oauth-client";
  if (
    kind === "support" ||
    (Object.hasOwn(record, "kind") && record["kind"] === "support")
  ) {
    const sessionKind = Object.hasOwn(record, "session_kind")
      ? record["session_kind"]
      : undefined;
    const tenantId = Object.hasOwn(record, "tenant_id")
      ? record["tenant_id"]
      : undefined;
    const grantRef = Object.hasOwn(record, "grant_ref")
      ? record["grant_ref"]
      : undefined;
    if (
      (sessionKind !== undefined && typeof sessionKind !== "string") ||
      (tenantId !== undefined && typeof tenantId !== "string") ||
      (grantRef !== undefined && typeof grantRef !== "string")
    ) {
      return { status: "invalid" };
    }
    return {
      status: "ok",
      actor: compact<Actor>({
        id: act.sub,
        kind: configured?.kind ?? "support",
        client: clientNameOf(configured?.clients, act.sub),
        sessionKind:
          typeof sessionKind === "string" && sessionKind !== ""
            ? sessionKind
            : undefined,
        tenant:
          typeof tenantId === "string" && tenantId !== ""
            ? tenantId
            : undefined,
        grantRef:
          typeof grantRef === "string" && grantRef !== ""
            ? grantRef
            : undefined,
      }),
      chain: act,
    };
  }
  return {
    status: "ok",
    actor: compact<Actor>({
      id: act.sub,
      kind,
      client: clientNameOf(configured?.clients, act.sub),
    }),
    chain: act,
  };
}

function delegationOf(
  claims: JwtClaims,
  options: JwtSubjectOptions,
  chain: unknown,
): Delegation | undefined {
  const paths = options.delegation;
  const scopes = asStringArray(readPath(claims, paths?.scopes ?? "scope"));
  const details = readPath(
    claims,
    paths?.authorizationDetails ?? "authorization_details",
  );
  const access = readPath(claims, paths?.access ?? "access");
  // SAFETY: arrays from a verified token; delegation matching compares each entry field by field.
  const authorizationDetails = Array.isArray(details)
    ? (details as AuthorizationDetail[])
    : undefined;
  // SAFETY: arrays from a verified token; delegation matching compares each entry field by field.
  const accessList = Array.isArray(access)
    ? (access as GnapAccess[])
    : undefined;
  const delegation = compact<Delegation>({
    scopes: scopes.length > 0 ? scopes : undefined,
    authorizationDetails,
    access: accessList,
    chain,
  });
  return Object.keys(delegation).length === 0 ? undefined : delegation;
}

function customClaims(
  claims: JwtClaims,
  reserved: readonly string[],
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(claims)) {
    if (reserved.includes(key)) {
      continue;
    }
    out[key] = value;
  }
  return out;
}

export function validateCustomClaims(
  claims: Record<string, unknown>,
  schema: StandardSchemaV1,
):
  | { readonly ok: true; readonly value: Record<string, unknown> }
  | { readonly ok: false } {
  const value = validateRecord(schema, claims);
  return value === undefined ? { ok: false } : { ok: true, value };
}

export function mapClaimsToSubject(
  claims: JwtClaims,
  options: JwtSubjectOptions,
): {
  readonly subject:
    | ReturnType<typeof anonymousSubject>
    | {
        readonly principal: JwtPrincipal;
        readonly actor?: Actor;
        readonly delegation?: Delegation;
        readonly context: Readonly<Record<string, unknown>>;
        readonly session?: string;
        readonly expiresAt?: number;
        readonly issuedAt?: number;
      };
  readonly invalidClaims: boolean;
  readonly invalidChain: boolean;
} {
  const paths = options.claims;
  const idPath = paths?.id ?? DEFAULT_CLAIMS.id;
  const id = readClaim(claims, idPath);
  if (typeof id !== "string" || id.length === 0) {
    return {
      subject: anonymousSubject(),
      invalidClaims: false,
      invalidChain: false,
    };
  }
  const tenantPath = paths?.tenant;
  const tenant =
    tenantPath === undefined ? undefined : readClaim(claims, tenantPath);
  const activeTenant = typeof tenant === "string" ? tenant : undefined;
  const roles = asStringArray(
    readClaim(claims, paths?.roles ?? DEFAULT_CLAIMS.roles),
  );
  const plans = asStringArray(
    readClaim(
      claims,
      paths?.plans ?? paths?.entitlements ?? DEFAULT_CLAIMS.entitlements,
    ),
  );
  const groups = asStringArray(
    readClaim(claims, paths?.groups ?? DEFAULT_CLAIMS.groups),
  );
  const claimedMemberships = membershipsFromClaim(
    paths?.memberships === undefined
      ? undefined
      : readClaim(claims, paths.memberships),
  );
  const memberships = [
    ...claimedMemberships,
    ...membershipsFromGroups(groups, options.groupRoles, activeTenant),
  ];
  const reserved = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "client_id",
    "scope",
    "cnf",
    "act",
    "sid",
    "acr",
    "amr",
    "auth_time",
    "roles",
    "groups",
    "entitlements",
    "authorization_details",
    "access",
    "nonce",
    "azp",
    ...PROFILE_CLAIMS,
  ];
  let extra = customClaims(claims, reserved);
  let invalidClaims = false;
  if (options.schema !== undefined) {
    const validated = validateCustomClaims(extra, options.schema);
    if (validated.ok) {
      extra = validated.value;
    } else {
      extra = {};
      invalidClaims = true;
    }
  }
  const binding = bindingOf(claims);
  const act = actorFromAct(claims, options);
  if (act.status === "invalid") {
    return {
      subject: anonymousSubject(),
      invalidClaims: false,
      invalidChain: true,
    };
  }
  const principal = freezeDeep(
    compact<JwtPrincipal>({
      id,
      issuer: typeof claims.iss === "string" ? claims.iss : undefined,
      kind: kindOf(claims, paths),
      roles: roles.length > 0 ? roles : undefined,
      plans: plans.length > 0 ? plans : undefined,
      memberships: memberships.length > 0 ? memberships : undefined,
      tenant: activeTenant,
      assurance: assuranceOf(claims, paths),
      binding: act.status === "absent" ? binding : undefined,
      claims: Object.keys(extra).length === 0 ? undefined : extra,
    }),
  );
  const actor =
    act.status === "absent"
      ? undefined
      : freezeDeep(compact<Actor>({ ...act.actor, binding }));
  const sessionPath = paths?.session ?? DEFAULT_CLAIMS.session;
  const sessionValue = readClaim(claims, sessionPath);
  const sessionExpiry = claims["session_expiry"];
  const exp = typeof claims.exp === "number" ? claims.exp : undefined;
  const expiresAt =
    typeof sessionExpiry === "number" && exp !== undefined
      ? Math.min(exp, sessionExpiry)
      : exp;
  return {
    subject: freezeDeep(
      compact({
        principal,
        actor,
        delegation:
          options.accept === "id-token"
            ? undefined
            : delegationOf(
                claims,
                options,
                act.status === "ok" ? act.chain : undefined,
              ),
        context: {},
        session: typeof sessionValue === "string" ? sessionValue : undefined,
        expiresAt,
        issuedAt:
          typeof claims.iat === "number" && Number.isFinite(claims.iat)
            ? claims.iat
            : undefined,
      }),
    ),
    invalidClaims,
    invalidChain: false,
  };
}

/**
 * `true` when a verified token is not an OpenID Connect ID token for one of
 * `clients`.
 */
export function idTokenMismatch(
  claims: JwtClaims,
  headerTyp: string | undefined,
  clients: string | readonly string[] | undefined,
): boolean {
  const typ = headerTyp?.toLowerCase();
  if (typ !== undefined && typ !== "jwt" && typ !== "application/jwt") {
    return true;
  }
  // OpenID Connect Core section 2 requires iat; section 3.1.3.7 points 4
  // and 5 require azp with several audiences and a client id when present.
  if (typeof claims.iat !== "number") {
    return true;
  }
  const aud = claims.aud;
  const audiences = Array.isArray(aud) ? aud : aud === undefined ? [] : [aud];
  const expected: readonly string[] =
    clients === undefined
      ? []
      : typeof clients === "string"
        ? [clients]
        : clients;
  const azp = claims["azp"];
  if (azp === undefined) {
    return audiences.length > 1;
  }
  return typeof azp !== "string" || !expected.includes(azp);
}

export function acceptMismatch(
  claims: JwtClaims,
  headerTyp: string | undefined,
  options: JwtSubjectOptions,
  audience: string | readonly string[] | undefined,
): boolean {
  const accept = options.accept ?? "access-token";
  const typ = headerTyp?.toLowerCase();
  if (accept === "id-token") {
    return idTokenMismatch(claims, headerTyp, audience);
  }
  if (options.profile === "fapi2" && typ !== "at+jwt") {
    return true;
  }
  if (typeof claims["nonce"] === "string") {
    return true;
  }
  if (audience !== undefined && typeof claims.aud === "string") {
    const expected = typeof audience === "string" ? audience : audience[0];
    if (claims.aud !== expected && typ !== "at+jwt") {
      return true;
    }
  }
  return false;
}
