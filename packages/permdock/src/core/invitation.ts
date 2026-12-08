import type { Denial } from "./decision.ts";
import type { SettingsSource } from "./interfaces.ts";
import type { InstanceHandle } from "./internals.ts";
import type { RoleChangeOptions } from "./ownership.ts";
import type { Membership } from "./subject.ts";
import type { Role } from "./vocabulary.ts";

import { compact, isReadonlyArray } from "./compact.ts";
import { freezeDeep } from "./freeze.ts";
import { internalsOf } from "./internals.ts";
import { decideOwnRole, instanceTenant } from "./ownership.ts";
import { ownRecord } from "./paths.ts";
import { customRolesFor } from "./role-loading.ts";
import { decideRoleSet, nameOf } from "./role-set.ts";
import { resolveScope, scopeList } from "./scopes.ts";
import { isSuspendedIn } from "./tenancy.ts";

/**
 * What one tenant decides about who joins it. `defaultRole` and
 * `restrictInvitations` narrow an invitation; `joinByDomain` with
 * `verifiedDomains` is the one setting that admits a person without an
 * invitation.
 */
export type MembershipPolicy = {
  /**
   * Email domains the tenant has proven it controls, as the application
   * verified them. A domain matches whole and without case: `acme.test` does
   * not cover `eu.acme.test`.
   */
  readonly verifiedDomains?: readonly string[];
  /** The role an invitation or a join gets when it names none. */
  readonly defaultRole?: string;
  /**
   * A principal whose verified email is under `verifiedDomains` may join
   * without an invitation. Without it every such join is denied.
   */
  readonly joinByDomain?: boolean;
  /** Only an address under `verifiedDomains` may be invited. */
  readonly restrictInvitations?: boolean;
};

/** The `detail.rule` of a `membership-policy` denial. */
export type MembershipPolicyViolation =
  | "default-role"
  | "domain"
  | "email-unverified"
  | "invitee"
  | "join-disabled"
  | "unavailable";

/** Who an invitation is for: an address, an existing principal, or both. */
export type Invitee = {
  /** The address the invitation is sent to. */
  readonly email?: string;
  /** The invitee's principal id, when they already have an account. */
  readonly id?: string;
  /** The kind of membership the invitee gets (`staff`, `contact`, ...). */
  readonly via?: string;
  /** The roles the invitee holds in the instance now, from the store. */
  readonly roles?: readonly string[];
  /** `idp` when the identity provider owns the invitee's membership. */
  readonly managedBy?: "idp";
};

export type InvitationRequest = {
  /** The scope the invitee joins (a declared name or alias). */
  readonly scope: string;
  /** The scope instance. */
  readonly id: string;
  /** Ids of the instance's ancestor scopes, as for `decideRoleChange`. */
  readonly within?: Readonly<Record<string, string>>;
  readonly invitee: Invitee;
  /**
   * The roles the invitee gets: Role leaves or declared names. Absent or empty:
   * the tenant's `memberships.defaultRole`.
   */
  readonly roles?: readonly (string | Role)[];
  /**
   * How many principals hold each role in the instance now, by role name. A
   * role with `min`, `max` or `transferOnly` missing here is denied.
   */
  readonly holders?: Readonly<Record<string, number>>;
};

/**
 * A granted invitation as plain JSON, for the application's own table.
 * `decideJoin` reads it back and checks it again; it is not signed.
 */
export type Invitation = {
  /** The declared scope name. */
  readonly scope: string;
  readonly id: string;
  /** The tenant the instance belongs to. */
  readonly tenant: string;
  readonly within?: Readonly<Record<string, string>>;
  /** The roles the invitee gets on joining. */
  readonly roles: readonly string[];
  readonly invitee: {
    /** Lower case, as `decideJoin` compares it. */
    readonly email?: string;
    readonly id?: string;
    readonly via?: string;
  };
  /** The principal id that invited. */
  readonly invitedBy: string;
};

export type InvitationDecision =
  | { readonly outcome: "granted"; readonly invitation: Invitation }
  | { readonly outcome: "denied"; readonly denials: readonly Denial[] };

export type InvitationOptions = RoleChangeOptions & {
  /**
   * Where the tenant's `memberships` policy comes from; defaults to the
   * instance's `settings`.
   */
  readonly settings?: SettingsSource;
};

type JoinBase = {
  /**
   * The joiner's address as the identity provider asserts it. Never a request
   * body or a model argument.
   */
  readonly email?: string;
  /**
   * `true` only when the identity provider verified `email` (OIDC
   * `email_verified`). Anything else leaves the address unverified.
   */
  readonly emailVerified?: boolean;
  /** The kind of membership the joiner gets, when the invitation names none. */
  readonly via?: string;
  /** The roles the joiner holds in the instance now, from the store. */
  readonly roles?: readonly string[];
  /** How many principals hold each role in the instance now, by role name. */
  readonly holders?: Readonly<Record<string, number>>;
};

/**
 * Accepting a stored invitation, or joining `tenant` through a verified email
 * domain.
 */
export type JoinRequest = JoinBase &
  (
    | {
        /** The invitation the application loaded from its own store. */
        readonly invitation: Invitation;
        readonly tenant?: undefined;
      }
    | { readonly tenant: string; readonly invitation?: undefined }
  );

/** `membership` is what the application writes for the joiner. */
export type JoinDecision =
  | { readonly outcome: "granted"; readonly membership: Membership }
  | { readonly outcome: "denied"; readonly denials: readonly Denial[] };

export type JoinOptions = {
  /**
   * Where the tenant's `memberships` policy comes from; defaults to the
   * instance's `settings`.
   */
  readonly settings?: SettingsSource;
};

type Denied = {
  readonly outcome: "denied";
  readonly denials: readonly Denial[];
};

function denied(
  reason: Denial["reason"],
  detail?: unknown,
  role: string | null = null,
): Denied {
  return freezeDeep({
    outcome: "denied" as const,
    denials: [compact<Denial>({ role, reason, detail })],
  });
}

function violates(rule: MembershipPolicyViolation): Denied {
  return denied("membership-policy", { rule });
}

// RFC 5321 section 4.5.3.1.3: a path is at most 256 octets, an address 254.
const ADDRESS_LENGTH = 254;

type Address = { readonly address: string; readonly domain: string };

/**
 * An address in the one form two of them are compared in: trimmed, NFC and
 * lower case. `undefined` for anything that is not `local@domain`.
 */
function addressOf(value: unknown): Address | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const address = value.trim().normalize("NFC").toLowerCase();
  const at = address.lastIndexOf("@");
  if (
    at <= 0 ||
    address.length > ADDRESS_LENGTH ||
    /[\s\p{Cc}\p{Cf}]/u.test(address)
  ) {
    return undefined;
  }
  const domain = address.slice(at + 1).replace(/\.$/u, "");
  return domain === "" ? undefined : { address, domain };
}

function domainOf(value: unknown): string | undefined {
  return typeof value === "string"
    ? value
        .trim()
        .normalize("NFC")
        .toLowerCase()
        .replace(/^@/u, "")
        .replace(/\.$/u, "")
    : undefined;
}

function underVerifiedDomain(
  policy: MembershipPolicy | undefined,
  address: Address | undefined,
): boolean {
  const domains = policy?.verifiedDomains;
  return (
    address !== undefined &&
    isReadonlyArray(domains) &&
    domains.some((domain) => domainOf(domain) === address.domain)
  );
}

function isId(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

function optionalId(value: unknown): value is string | undefined {
  return value === undefined || isId(value);
}

/** Distinct role names, or `undefined` when the list is malformed. */
function roleNames(roles: unknown): readonly string[] | undefined {
  if (roles === undefined) {
    return [];
  }
  if (!isReadonlyArray(roles)) {
    return undefined;
  }
  const names = roles.map((role) => nameOf(role));
  return names.every((name): name is string => name !== undefined)
    ? [...new Set(names)]
    : undefined;
}

function idRecord(
  value: unknown,
): Readonly<Record<string, string>> | undefined {
  const record = ownRecord(value);
  if (record === undefined) {
    return undefined;
  }
  const out: Record<string, string> = {};
  for (const [key, id] of Object.entries(record)) {
    if (!isId(id)) {
      return undefined;
    }
    out[key] = id;
  }
  return out;
}

function countRecord(
  value: unknown,
): Readonly<Record<string, number>> | undefined {
  const record = ownRecord(value);
  if (record === undefined) {
    return undefined;
  }
  const out: Record<string, number> = {};
  for (const [key, count] of Object.entries(record)) {
    if (typeof count === "number") {
      out[key] = count;
    }
  }
  return out;
}

type Loaded =
  | { readonly ok: true; readonly policy: MembershipPolicy | undefined }
  | { readonly ok: false };

async function membershipPolicy(
  settings: SettingsSource | undefined,
  tenant: string,
): Promise<Loaded> {
  if (settings === undefined) {
    return { ok: true, policy: undefined };
  }
  try {
    const found = ownRecord((await settings.settingsFor(tenant))?.memberships);
    return { ok: true, policy: found };
  } catch {
    return { ok: false };
  }
}

/** The roles to give: those named, else the tenant's default role. */
function rolesOr(
  named: readonly string[],
  policy: MembershipPolicy | undefined,
): readonly string[] {
  if (named.length > 0) {
    return named;
  }
  return isId(policy?.defaultRole) ? [policy.defaultRole] : [];
}

/**
 * Whether the subject of `permdock` may invite `request.invitee` into one scope
 * instance with `request.roles`. Each role is an assign under the rules of
 * `decideRoleChange`: `assigns`, the ceiling, `for`, `exclusiveWith`, `max` and
 * `transferOnly`, with the tenant resolved the same way. The tenant's
 * `memberships` settings supply `defaultRole` for an invitation that names no
 * role, and with `restrictInvitations` deny an address outside
 * `verifiedDomains`; a settings source that throws denies with
 * `membership-policy` and `rule: 'unavailable'`. PermDock stores nothing: the
 * application keeps the `invitation` of a `granted` answer and passes it to
 * `decideJoin` when the invitee accepts. An instance built from a snapshot
 * denies with `unsupported`.
 */
export async function decideInvitation(
  permdock: InstanceHandle,
  request: InvitationRequest,
  options: InvitationOptions = {},
): Promise<InvitationDecision> {
  const internals = internalsOf(permdock);
  if (internals === undefined) {
    return denied("unsupported");
  }
  const principal = internals.subject.principal;
  if (principal === null) {
    return denied("anonymous");
  }
  const input = ownRecord(request);
  const invitee = ownRecord(input?.["invitee"]);
  const named = roleNames(input?.["roles"]);
  const held = roleNames(invitee?.["roles"]);
  const email = invitee?.["email"];
  const address = addressOf(email);
  const within =
    input?.["within"] === undefined ? undefined : idRecord(input["within"]);
  const holders =
    input?.["holders"] === undefined
      ? undefined
      : countRecord(input["holders"]);
  const scopes = scopeList(internals.policy.scopes);
  const id = input?.["id"];
  const inviteeId = invitee?.["id"];
  const via = invitee?.["via"];
  const managedBy = invitee?.["managedBy"];
  if (
    input === undefined ||
    invitee === undefined ||
    named === undefined ||
    held === undefined ||
    !isId(id) ||
    input["scope"] === "global" ||
    typeof input["scope"] !== "string" ||
    (input["within"] !== undefined && within === undefined) ||
    (input["holders"] !== undefined && holders === undefined) ||
    !optionalId(inviteeId) ||
    !optionalId(via) ||
    (managedBy !== undefined && managedBy !== "idp") ||
    (email === undefined ? inviteeId === undefined : address === undefined)
  ) {
    return denied("validation");
  }
  const scope = resolveScope(scopes, input["scope"]);
  if (scope === undefined) {
    return denied("scope", { expected: null });
  }
  const placed = instanceTenant(
    principal,
    scopes,
    { scope, id, within },
    internals.now(),
    options.trusted === true,
  );
  const tenant = placed.tenant;
  if (tenant === undefined) {
    return denied("no-membership", { scope, id });
  }
  const loaded = await membershipPolicy(
    options.settings ?? internals.env.settings,
    tenant,
  );
  if (!loaded.ok) {
    return violates("unavailable");
  }
  const roles = rolesOr(named, loaded.policy);
  if (roles.length === 0) {
    return violates("default-role");
  }
  if (
    loaded.policy?.restrictInvitations === true &&
    !underVerifiedDomain(loaded.policy, address)
  ) {
    return violates("domain");
  }
  if (roles.every((role) => held.includes(role))) {
    return denied("validation", { roles: "held" });
  }
  const set = decideRoleSet(
    permdock,
    compact({
      scope,
      id,
      within,
      // An invitee without an account has no id yet; this one cannot be the inviter's.
      target: compact({
        id: inviteeId ?? `${principal.id}\u0000invitee`,
        via,
        roles: held,
        managedBy,
      }),
      roles: [...held, ...roles],
      holders,
    }),
    options.trusted === true ? { trusted: true } : {},
  );
  if (set.outcome === "denied") {
    return freezeDeep({ outcome: "denied" as const, denials: set.denials });
  }
  return freezeDeep({
    outcome: "granted" as const,
    invitation: compact<Invitation>({
      scope,
      id,
      tenant,
      within,
      roles,
      invitee: compact({ email: address?.address, id: inviteeId, via }),
      invitedBy: principal.id,
    }),
  });
}

type Place = {
  readonly scope: string;
  readonly id: string;
  readonly tenant: string;
  readonly within: Readonly<Record<string, string>> | undefined;
};

type StoredInvitation = Place & {
  readonly roles: readonly string[];
  readonly email: Address | undefined;
  readonly inviteeId: string | undefined;
  readonly via: string | undefined;
  readonly invitedBy: string | undefined;
};

/** A stored invitation read field by field; `undefined` when one is malformed. */
function storedInvitation(
  value: unknown,
  root: string | undefined,
  resolve: (name: unknown) => string | undefined,
): StoredInvitation | undefined {
  const record = ownRecord(value);
  const invitee = ownRecord(record?.["invitee"]);
  if (record === undefined || invitee === undefined) {
    return undefined;
  }
  const scope = resolve(record["scope"]);
  const id = record["id"];
  const tenant = record["tenant"];
  const roles = roleNames(record["roles"]);
  const within =
    record["within"] === undefined ? undefined : idRecord(record["within"]);
  const email = invitee["email"];
  const address = addressOf(email);
  const inviteeId = invitee["id"];
  const via = invitee["via"];
  const invitedBy = record["invitedBy"];
  if (
    scope === undefined ||
    !isId(id) ||
    !isId(tenant) ||
    (scope === root && tenant !== id) ||
    roles === undefined ||
    roles.length === 0 ||
    (record["within"] !== undefined && within === undefined) ||
    !optionalId(inviteeId) ||
    !optionalId(via) ||
    !optionalId(invitedBy) ||
    (email === undefined ? inviteeId === undefined : address === undefined)
  ) {
    return undefined;
  }
  return {
    scope,
    id,
    tenant,
    within,
    roles,
    email: address,
    inviteeId,
    via,
    invitedBy,
  };
}

/**
 * Whether the subject of `permdock` may become a member: by accepting
 * `request.invitation`, or without one through a verified email domain of
 * `request.tenant`. An invitation is for the principal it names, or for the
 * address it names when the identity provider verified the joiner's. A join by
 * domain needs the tenant's `memberships.joinByDomain`, a verified address
 * under `verifiedDomains` and a `defaultRole`. Either way each role passes the
 * rules of `decideRoleChange` that need no assigner (`for`, `exclusiveWith`,
 * `max`, `transferOnly`) and is one a tenant can hand out, and a principal
 * suspended or disabled in the tenant is denied with `suspended`. It never
 * writes: the application stores `membership` after a `granted` answer. An
 * instance built from a snapshot denies with `unsupported`.
 */
export async function decideJoin(
  permdock: InstanceHandle,
  request: JoinRequest,
  options: JoinOptions = {},
): Promise<JoinDecision> {
  const internals = internalsOf(permdock);
  if (internals === undefined) {
    return denied("unsupported");
  }
  const principal = internals.subject.principal;
  if (principal === null) {
    return denied("anonymous");
  }
  const scopes = scopeList(internals.policy.scopes);
  const root = scopes[0]?.name;
  const input = ownRecord(request);
  const held = roleNames(input?.["roles"]);
  const holders =
    input?.["holders"] === undefined
      ? undefined
      : countRecord(input["holders"]);
  const email = input?.["email"];
  const address = addressOf(email);
  const requestVia = input?.["via"];
  if (
    input === undefined ||
    root === undefined ||
    held === undefined ||
    (input["holders"] !== undefined && holders === undefined) ||
    (email !== undefined && address === undefined) ||
    !optionalId(requestVia) ||
    (input["invitation"] === undefined) === (input["tenant"] === undefined)
  ) {
    return denied("validation");
  }
  const invitation =
    input["invitation"] === undefined
      ? undefined
      : storedInvitation(input["invitation"], root, (name) =>
          resolveScope(scopes, name),
        );
  const tenant = invitation?.tenant ?? input["tenant"];
  if (
    (input["invitation"] !== undefined && invitation === undefined) ||
    !isId(tenant)
  ) {
    return denied("validation");
  }
  if (isSuspendedIn(principal, tenant)) {
    return denied("suspended");
  }
  const loaded = await membershipPolicy(
    options.settings ?? internals.env.settings,
    tenant,
  );
  if (!loaded.ok) {
    return violates("unavailable");
  }
  const policy = loaded.policy;
  const verified = input["emailVerified"] === true ? address : undefined;
  let roles: readonly string[];
  if (invitation === undefined) {
    if (policy?.joinByDomain !== true) {
      return violates("join-disabled");
    }
    if (verified === undefined) {
      return violates("email-unverified");
    }
    if (!underVerifiedDomain(policy, verified)) {
      return violates("domain");
    }
    roles = rolesOr([], policy);
    if (roles.length === 0) {
      return violates("default-role");
    }
  } else {
    if (invitation.inviteeId === undefined) {
      if (verified === undefined) {
        return violates("email-unverified");
      }
      if (verified.address !== invitation.email?.address) {
        return violates("invitee");
      }
    } else if (invitation.inviteeId !== principal.id) {
      return violates("invitee");
    }
    if (
      policy?.restrictInvitations === true &&
      !underVerifiedDomain(policy, invitation.email)
    ) {
      return violates("domain");
    }
    roles = invitation.roles;
  }
  const place: Place = invitation ?? {
    scope: root,
    id: tenant,
    tenant,
    within: undefined,
  };
  const via = invitation?.via ?? requestVia;
  const after = [...new Set([...held, ...roles])];
  // A joiner is not in the tenant yet, so the instance never loaded its custom roles.
  const custom = await customRolesFor(
    internals.env.roleSource,
    [tenant],
    [],
    undefined,
    () => roles,
    internals.env.memo,
  );
  const denials = roles
    .filter((role) => !held.includes(role))
    .flatMap((role) => {
      const count = holders?.[role];
      const decision = decideOwnRole(
        permdock,
        compact({
          kind: "assign" as const,
          role,
          scope: place.scope,
          id: place.id,
          within: { ...place.within, [root]: tenant },
          target: compact({
            id: principal.id,
            via,
            roles: after.filter((other) => other !== role),
          }),
          holders: count,
        }),
        custom,
      );
      return decision.outcome === "denied" ? decision.denials : [];
    });
  if (denials.length > 0) {
    return freezeDeep({ outcome: "denied" as const, denials });
  }
  return freezeDeep({
    outcome: "granted" as const,
    membership: compact<Membership>({
      scope: place.scope,
      id: place.id,
      within: place.within,
      roles: after,
      via,
      grantedBy: invitation?.invitedBy,
    }),
  });
}
