import type { Denial } from "./decision.ts";
import type { InstanceHandle } from "./internals.ts";
import type {
  Invitation,
  InvitationDecision,
  InvitationOptions,
  JoinDecision,
  JoinOptions,
} from "./invitation.ts";
import type {
  AdvisorAccessOptions,
  AdvisorSpec,
  Grant,
  Policy,
  RoleBinding,
} from "./policy-types.ts";
import type { Membership, Subject } from "./subject.ts";
import type { Role } from "./vocabulary.ts";

import { compact, isReadonlyArray } from "./compact.ts";
import { freezeDeep } from "./freeze.ts";
import { flattenPermissions } from "./grant-builders.ts";
import { authenticated } from "./grantee.ts";
import { sameId } from "./ids.ts";
import { internalsOf } from "./internals.ts";
import { decideInvitation, decideJoin } from "./invitation.ts";
import { ownRecord } from "./paths.ts";
import { role } from "./role-builder.ts";
import { nameOf } from "./role-set.ts";
import { rootScope, scopeList } from "./scopes.ts";
import { isMembershipExpired } from "./tenancy.ts";
import { assertDuration } from "./time.ts";

const DEFAULT_KIND = "advisor";

/**
 * Advisor access: a role that a person of another organization (an accountant,
 * an auditor, a lawyer) holds inside a client tenant only through a membership
 * of the advisor kind. That kind is closed: it holds the advisor roles of the
 * kind and nothing else, and nothing at all without `expiresAt`. `fields` clips
 * every allow of the role, and `forbid` compiles to deny grants scoped to the
 * kind. Who may invite is the `assigns` of the client's roles.
 */
export function advisorAccess<const S extends string>(
  options: AdvisorAccessOptions<S> & { readonly on: S },
): RoleBinding<S>;
/** Advisor access held in the `tenant` scope. */
export function advisorAccess(
  options: AdvisorAccessOptions<never>,
): RoleBinding<"tenant">;
export function advisorAccess(options: AdvisorAccessOptions): RoleBinding {
  assertDuration(
    options.maxDuration,
    `advisorAccess maxDuration on role '${options.role}'`,
  );
  const kind = options.kind ?? DEFAULT_KIND;
  if (typeof options.from !== "string" || options.from === "") {
    throw new Error(
      `PermDock: advisorAccess on role '${options.role}' needs from, the scope of the advisor's firm`,
    );
  }
  const binding = role(options.role, options.grants, {
    on: options.on ?? "tenant",
    for: [kind],
    ...(options.meta === undefined ? {} : { meta: options.meta }),
  });
  const denies = (options.forbid ?? [])
    .flatMap((item) => flattenPermissions(item))
    .map((leaf) =>
      freezeDeep(
        compact<Grant>({
          permission: leaf,
          effect: "deny",
          to: authenticated(),
          role: options.role,
          scope: "global",
          viaOnly: kind,
          portable: false,
        }),
      ),
    );
  const advisor: AdvisorSpec = freezeDeep(
    compact<AdvisorSpec>({
      role: options.role,
      kind,
      from: options.from,
      maxDuration: options.maxDuration,
      fields:
        options.fields === undefined
          ? undefined
          : Object.fromEntries(
              Object.entries(options.fields).map(([resource, fields]) => [
                resource,
                [...new Set(fields)],
              ]),
            ),
    }),
  );
  return freezeDeep({
    ...binding,
    grants: [...binding.grants, ...denies],
    advisor,
  });
}

/** The advisor spec of a declared role; `undefined` for any other name. */
function advisorSpecOf(policy: Policy, name: string): AdvisorSpec | undefined {
  return policy.rolesByName.get(name)?.advisor;
}

/** An advisor invitation: a client tenant asks a firm's person in. */
export type AdvisorInvitationRequest = {
  /** The client tenant: an instance of the advisor roles' root scope. */
  readonly id: string;
  /** The firm: an instance of the advisor kind's `from` scope. */
  readonly firm: string;
  readonly invitee: { readonly email?: string; readonly id?: string };
  /** Advisor roles of one kind. */
  readonly roles: readonly (string | Role)[];
  /**
   * When the access ends, as NumericDate seconds: after now and at most the
   * roles' `maxDuration` away.
   */
  readonly expiresAt: number;
  /** Why the tenant grants access; recorded on the membership. */
  readonly reason?: string;
  /** How many principals hold each role in the tenant now, by role name. */
  readonly holders?: Readonly<Record<string, number>>;
};

/** A granted advisor invitation, as plain JSON for the application's table. */
export type AdvisorInvitation = Invitation & {
  readonly firm: { readonly scope: string; readonly id: string };
  readonly expiresAt: number;
  readonly reason?: string;
};

export type AdvisorInvitationDecision =
  | { readonly outcome: "granted"; readonly invitation: AdvisorInvitation }
  | { readonly outcome: "denied"; readonly denials: readonly Denial[] };

type Denied = {
  readonly outcome: "denied";
  readonly denials: readonly Denial[];
};

function denied(reason: Denial["reason"], detail?: unknown): Denied {
  return freezeDeep({
    outcome: "denied" as const,
    denials: [compact<Denial>({ role: null, reason, detail })],
  });
}

function isId(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

type Kind = { readonly roles: readonly string[]; readonly spec: AdvisorSpec };

/**
 * The advisor kind every named role belongs to, or the denial: an undeclared
 * role is `unknown-role`, a role that is not an advisor role or a list that
 * mixes kinds is `not-allowed-for-membership`.
 */
function kindOf(policy: Policy, roles: unknown): Kind | Denied {
  if (!isReadonlyArray(roles) || roles.length === 0) {
    return denied("validation", { roles: "required" });
  }
  const names = roles.map((item) => nameOf(item));
  if (!names.every((name): name is string => name !== undefined)) {
    return denied("validation", { roles: "invalid" });
  }
  const specs: AdvisorSpec[] = [];
  for (const name of new Set(names)) {
    if (!policy.rolesByName.has(name)) {
      return denied("unknown-role", { role: name });
    }
    const spec = advisorSpecOf(policy, name);
    const first = specs[0];
    if (
      spec === undefined ||
      (first !== undefined && spec.kind !== first.kind)
    ) {
      return denied("not-allowed-for-membership", { role: name });
    }
    specs.push(spec);
  }
  const [spec] = specs;
  return spec === undefined
    ? denied("validation", { roles: "required" })
    : { roles: [...new Set(names)], spec };
}

/** The shortest `maxDuration` of the roles. */
function maxDurationOf(policy: Policy, roles: readonly string[]): number {
  return Math.min(
    ...roles.map(
      (name) => advisorSpecOf(policy, name)?.maxDuration ?? Number.NaN,
    ),
  );
}

/**
 * Whether the subject of `permdock`, inside the client tenant `request.id`, may
 * invite a firm's person as an advisor with `request.roles` until
 * `request.expiresAt`. The roles must be advisor roles of one kind and the
 * expiry must lie after now and within their shortest `maxDuration`
 * (`validation` with `detail.expiresAt` otherwise). Each role is then an assign
 * under `decideInvitation`, so the inviter needs `assigns` on it. The answer
 * carries the invitation to store; `decideAdvisorJoin` checks it again when the
 * advisor accepts. PermDock stores nothing.
 */
export async function decideAdvisorInvitation(
  permdock: InstanceHandle,
  request: AdvisorInvitationRequest,
  options: InvitationOptions = {},
): Promise<AdvisorInvitationDecision> {
  const internals = internalsOf(permdock);
  if (internals === undefined) {
    return denied("unsupported");
  }
  const policy = internals.policy;
  const input = ownRecord(request);
  const kind = kindOf(policy, input?.["roles"]);
  if ("outcome" in kind) {
    return kind;
  }
  const id = input?.["id"];
  const firm = input?.["firm"];
  const reason = input?.["reason"];
  const invitee = ownRecord(input?.["invitee"]);
  if (
    !isId(id) ||
    !isId(firm) ||
    invitee === undefined ||
    (reason !== undefined && typeof reason !== "string")
  ) {
    return denied("validation");
  }
  const root = rootScope(scopeList(policy.scopes));
  if (kind.spec.from === root && sameId(firm, id)) {
    return denied("validation", { firm: "is-tenant" });
  }
  const now = Math.floor(internals.now());
  const expiresAt = input?.["expiresAt"];
  const longest = maxDurationOf(policy, kind.roles);
  if (
    typeof expiresAt !== "number" ||
    !Number.isFinite(expiresAt) ||
    expiresAt <= now ||
    expiresAt - now > longest
  ) {
    return denied("validation", {
      expiresAt: typeof expiresAt === "number" ? expiresAt : null,
      maxDuration: longest,
    });
  }
  // SAFETY: decideInvitation checks every field of the request it reads.
  const decision: InvitationDecision = await decideInvitation(
    permdock,
    compact({
      scope: root ?? "tenant",
      id,
      invitee: compact({
        email: invitee["email"],
        id: invitee["id"],
        via: kind.spec.kind,
      }),
      roles: kind.roles,
      holders: input?.["holders"],
    }) as Parameters<typeof decideInvitation>[1],
    options,
  );
  if (decision.outcome === "denied") {
    return decision;
  }
  return freezeDeep({
    outcome: "granted" as const,
    invitation: compact<AdvisorInvitation>({
      ...decision.invitation,
      firm: { scope: kind.spec.from, id: firm },
      expiresAt: Math.floor(expiresAt),
      reason: reason === "" ? undefined : reason,
    }),
  });
}

/** Accepting a stored advisor invitation. */
export type AdvisorJoinRequest = {
  /** The invitation the application loaded from its own store. */
  readonly invitation: AdvisorInvitation;
  /** The joiner's address as the identity provider asserts it. */
  readonly email?: string;
  /** `true` only when the identity provider verified `email`. */
  readonly emailVerified?: boolean;
  /** The roles the joiner holds on an advisor membership in the tenant now. */
  readonly roles?: readonly string[];
  /** How many principals hold each role in the tenant now, by role name. */
  readonly holders?: Readonly<Record<string, number>>;
};

/**
 * Whether the subject of `permdock` may accept an advisor invitation. The
 * joiner must hold a live membership in the firm the invitation names, read
 * from their own verified memberships, never from the request (`no-membership`
 * otherwise). A lapsed invitation denies with `expired-membership`. Then
 * `decideJoin` applies its rules, and a granted answer carries the membership
 * to write: the advisor kind, `expiresAt`, the inviter as `grantedBy`, the firm
 * as `member.group` and the reason.
 */
export async function decideAdvisorJoin(
  permdock: InstanceHandle,
  request: AdvisorJoinRequest,
  options: JoinOptions = {},
): Promise<JoinDecision> {
  const internals = internalsOf(permdock);
  if (internals === undefined) {
    return denied("unsupported");
  }
  const policy = internals.policy;
  const principal = internals.subject.principal;
  if (principal === null) {
    return denied("anonymous");
  }
  const input = ownRecord(request);
  const invitation = ownRecord(input?.["invitation"]);
  const invitee = ownRecord(invitation?.["invitee"]);
  const firm = ownRecord(invitation?.["firm"]);
  const expiresAt = invitation?.["expiresAt"];
  const reason = invitation?.["reason"];
  const kind = kindOf(policy, invitation?.["roles"]);
  if ("outcome" in kind) {
    return kind;
  }
  if (
    invitation === undefined ||
    invitee?.["via"] !== kind.spec.kind ||
    firm?.["scope"] !== kind.spec.from ||
    !isId(firm["id"]) ||
    typeof expiresAt !== "number" ||
    !Number.isFinite(expiresAt) ||
    (reason !== undefined && typeof reason !== "string")
  ) {
    return denied("validation");
  }
  const now = internals.now();
  if (expiresAt <= now) {
    return denied("expired-membership");
  }
  const firmId = firm["id"];
  const inFirm = (principal.memberships ?? []).some(
    (membership) =>
      membership.scope === kind.spec.from &&
      sameId(membership.id, firmId) &&
      !isMembershipExpired(membership, now),
  );
  if (!inFirm) {
    return denied("no-membership", { scope: kind.spec.from, id: firmId });
  }
  // SAFETY: decideJoin reads the request and the invitation field by field and denies a malformed one.
  const joined = await decideJoin(
    permdock,
    compact({
      invitation,
      email: input?.["email"],
      emailVerified: input?.["emailVerified"],
      roles: input?.["roles"],
      holders: input?.["holders"],
    }) as Parameters<typeof decideJoin>[1],
    options,
  );
  if (joined.outcome === "denied") {
    return joined;
  }
  return freezeDeep({
    outcome: "granted" as const,
    membership: compact<Membership>({
      ...joined.membership,
      via: kind.spec.kind,
      expiresAt: Math.floor(expiresAt),
      member: { group: firmId },
      reason: reason === "" ? undefined : reason,
    }),
  });
}

/** One client tenant an advisor works in. */
export type AdvisorTenant = {
  readonly tenant: string;
  /** The advisor kind of the membership. */
  readonly kind: string;
  /** The firm the membership was granted to (`member.group`), when recorded. */
  readonly firm?: string;
  readonly roles: readonly string[];
  readonly expiresAt: number;
  readonly grantedBy?: string;
};

/**
 * The client tenants the subject works in as an advisor: every live advisor
 * membership that still holds a role, in membership order. It lists and never
 * decides; a firm's overview across its clients starts here. An instance built
 * from a snapshot lists nothing.
 */
export function advisorTenants(
  permdock: InstanceHandle,
): readonly AdvisorTenant[] {
  const internals = internalsOf(permdock);
  if (internals === undefined) {
    return [];
  }
  return advisorTenantsOf(internals.policy, internals.subject, internals.now());
}

function advisorTenantsOf(
  policy: Policy,
  subject: Subject,
  now: number,
): readonly AdvisorTenant[] {
  const root = rootScope(scopeList(policy.scopes));
  const kinds = policy.index.advisorKinds;
  return freezeDeep(
    (subject.principal?.memberships ?? []).flatMap((membership) => {
      const { via, id, expiresAt } = membership;
      if (
        via === undefined ||
        !kinds.has(via) ||
        membership.scope !== root ||
        id === undefined ||
        expiresAt === undefined ||
        isMembershipExpired(membership, now) ||
        membership.roles.length === 0
      ) {
        return [];
      }
      return [
        compact<AdvisorTenant>({
          tenant: id,
          kind: via,
          firm: membership.member?.group,
          roles: membership.roles,
          expiresAt,
          grantedBy: membership.grantedBy,
        }),
      ];
    }),
  );
}
