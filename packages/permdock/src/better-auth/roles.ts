import type { DecisionSink, CustomRoleSource } from "../core/interfaces.ts";
import type { PermissionTree } from "../core/permission-types.ts";
import type { RoleBinding } from "../core/policy-types.ts";
import type { CustomRole } from "../core/subject.ts";
import type { DynamicOrgRole } from "./parse.ts";
import type {
  BetterAuthAccessControl,
  BetterAuthLike,
  BetterAuthRoleChangeEvent,
  BetterAuthCustomRoleSourceOptions,
  BetterAuthStatements,
  BetterAuthUnmatchedStatement,
} from "./types.ts";

import { compact } from "../core/compact.ts";
import { freezeDeep } from "../core/freeze.ts";
import { allow } from "../core/grant-builders.ts";
import { listPermissions } from "../core/permission-registry.ts";
import { role } from "../core/role-builder.ts";
import { membershipEvent } from "../core/sink.ts";
import {
  asStatements,
  parseOrganizationRoleRows,
  parseOrganizationRoles,
  statementsCover,
} from "./parse.ts";

export type SeededRoles = RoleBinding<"tenant">[] & {
  readonly unmatched: readonly BetterAuthUnmatchedStatement[];
};

function statementsOf(
  accessRole: BetterAuthAccessControl["roles"][string],
): BetterAuthStatements {
  return asStatements(accessRole.statements ?? accessRole.permissions);
}

export function rolesFromAccessControl(
  access: BetterAuthAccessControl,
  permissions: PermissionTree,
  options: { readonly on?: "tenant" | "global" } = {},
): SeededRoles {
  const leaves = listPermissions(permissions);
  const unmatched: BetterAuthUnmatchedStatement[] = [];
  const roles: RoleBinding<"tenant">[] = [];
  for (const [name, accessRole] of Object.entries(access.roles)) {
    const statements = statementsOf(accessRole);
    const grants = [];
    for (const [resource, actions] of Object.entries(statements)) {
      for (const action of actions) {
        const leaf = leaves.find(
          (item) => item.resource === resource && item.action === action,
        );
        if (leaf === undefined) {
          unmatched.push({ role: name, resource, action });
          continue;
        }
        grants.push(allow(leaf));
      }
    }
    roles.push(
      options.on === "tenant"
        ? role(name, grants, { on: "tenant" })
        : role(name, grants),
    );
  }
  return Object.assign(roles, { unmatched });
}

/** Above any organization's role count; a read that fills it is not trusted. */
const ROLE_LIMIT = 5000;

/**
 * The `organizationRole` rows of several organizations in one adapter read, or
 * `undefined` when the adapter is missing, throws or may have cut the list.
 */
async function roleRows(
  auth: BetterAuthLike,
  tenants: string[],
): Promise<Map<string, DynamicOrgRole[]> | undefined> {
  try {
    const context = await auth.$context;
    const findMany = context?.adapter?.findMany;
    if (findMany === undefined) {
      return undefined;
    }
    const rows = await findMany({
      model: "organizationRole",
      where: [{ field: "organizationId", value: tenants, operator: "in" }],
      limit: ROLE_LIMIT,
    });
    return Array.isArray(rows) && rows.length < ROLE_LIMIT
      ? parseOrganizationRoleRows(rows)
      : undefined;
  } catch {
    return undefined;
  }
}

export function betterAuthCustomRoleSource(
  auth: BetterAuthLike,
  options: BetterAuthCustomRoleSourceOptions = {},
): CustomRoleSource {
  const assignableRoles = options.assignable ?? [];
  const customRole = (tenant: string, item: DynamicOrgRole): CustomRole =>
    freezeDeep(
      compact<CustomRole>({
        tenant,
        name: item.name,
        includes: assignableRoles
          .filter((declared) =>
            statementsCover(item.statements, declared.statements),
          )
          .map((declared) => declared.name),
      }),
    );
  const rolesFor = async (tenant: string): Promise<CustomRole[]> => {
    try {
      const raw = await auth.api?.listOrganizationRoles?.({
        query: { organizationId: tenant },
        headers: options.headers,
      });
      return parseOrganizationRoles(raw).map((item) =>
        customRole(tenant, item),
      );
    } catch {
      return [];
    }
  };
  return {
    rolesFor,
    async rolesForMany(tenants: readonly string[]): Promise<CustomRole[]> {
      const asked = [...new Set(tenants)];
      if (asked.length === 0) {
        return [];
      }
      const rows = await roleRows(auth, asked);
      if (rows === undefined) {
        const each = await Promise.all(asked.map((tenant) => rolesFor(tenant)));
        return each.flat();
      }
      return asked.flatMap((tenant) =>
        (rows.get(tenant) ?? []).map((item) => customRole(tenant, item)),
      );
    },
    assignable(): string[] {
      return assignableRoles.map((item) => item.name);
    },
  };
}

/**
 * A team role sits in the second scope inside its organization; an organization
 * role in the first.
 */
function scopeOfChange(event: BetterAuthRoleChangeEvent): {
  readonly scope?: string;
  readonly id?: string;
  readonly within?: Readonly<Record<string, string>>;
} {
  const tenant = event.organizationId;
  if (tenant === undefined) {
    return {};
  }
  return event.teamId === undefined
    ? { scope: "tenant", id: tenant }
    : { scope: "team", id: event.teamId, within: { tenant } };
}

export function onRoleChange(
  refresh: (event: BetterAuthRoleChangeEvent) => void | Promise<void>,
  options: { readonly sink?: DecisionSink } = {},
): (event: BetterAuthRoleChangeEvent) => Promise<void> {
  return async (event: BetterAuthRoleChangeEvent): Promise<void> => {
    await refresh(event);
    const sink = options.sink;
    if (sink === undefined || event.userId === undefined) {
      return;
    }
    const added =
      event.role !== undefined && event.role !== event.previousRole
        ? [event.role]
        : [];
    const removed =
      event.previousRole !== undefined && event.previousRole !== event.role
        ? [event.previousRole]
        : [];
    const operation =
      event.previousRole === undefined
        ? "added"
        : event.role === undefined
          ? "removed"
          : "changed";
    try {
      await sink.write([
        membershipEvent(
          compact<Parameters<typeof membershipEvent>[0]>({
            source: "better-auth",
            operation,
            principal: { id: event.userId },
            ...scopeOfChange(event),
            roles: { added, removed },
            by: event.by,
          }),
        ),
      ]);
    } catch {
      // A throwing sink must never fail the role change.
    }
  };
}
