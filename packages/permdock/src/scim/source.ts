import type { MembershipSource } from "../core/interfaces.ts";
import type { Membership } from "../core/subject.ts";
import type {
  DirectoryGroup,
  DirectoryMembershipSourceOptions,
  DirectoryStore,
  DirectoryUser,
} from "./types.ts";

import { compact } from "../core/compact.ts";
import { groupRolesFor } from "./group-roles.ts";

function allowedRoles(
  roles: readonly string[] | undefined,
  assignable: readonly string[] | undefined,
  onUnknownRole: ((name: string) => void) | undefined,
): readonly string[] {
  if (roles === undefined) {
    return [];
  }
  if (assignable === undefined) {
    return roles;
  }
  const allowed = new Set(assignable);
  const kept: string[] = [];
  for (const name of roles) {
    if (allowed.has(name)) {
      kept.push(name);
      continue;
    }
    onUnknownRole?.(name);
  }
  return kept;
}

async function lookupUser(
  store: DirectoryStore,
  tenant: string,
  attribute: "externalId" | "userName",
  principalId: string,
): Promise<DirectoryUser | null> {
  const found = await store.findUsers(
    tenant,
    { op: "eq", attribute, value: principalId },
    { startIndex: 1, count: 1 },
  );
  return found.Resources[0] ?? null;
}

async function findUser(
  store: DirectoryStore,
  tenant: string,
  principalId: string,
  match: DirectoryMembershipSourceOptions["match"],
): Promise<DirectoryUser | null> {
  const mode = match ?? "either";
  if (mode === "externalId" || mode === "either") {
    const user = await lookupUser(store, tenant, "externalId", principalId);
    if (user !== null) {
      return user;
    }
  }
  if (mode === "userName" || mode === "either") {
    return lookupUser(store, tenant, "userName", principalId);
  }
  return null;
}

const NESTED_GROUP_DEPTH = 8;
const NESTED_GROUP_DEPTH_MAX = 32;

function nestedDepth(
  option: DirectoryMembershipSourceOptions["nestedGroups"],
): number {
  if (option === undefined) {
    return 0;
  }
  if (option === true) {
    return NESTED_GROUP_DEPTH;
  }
  const depth: unknown = typeof option === "object" ? option.depth : undefined;
  return typeof depth === "number" && Number.isSafeInteger(depth) && depth > 0
    ? Math.min(depth, NESTED_GROUP_DEPTH_MAX)
    : 0;
}

/**
 * The user's groups, then the groups that hold those as members, one level per
 * round and at most `depth` rounds. `seen` keeps a group to its first, nearest
 * level, which also ends a cycle. A throw fails the whole lookup.
 */
async function groupsOf(
  store: DirectoryStore,
  tenant: string,
  userId: string,
  depth: number,
): Promise<readonly DirectoryGroup[]> {
  const found = [...(await store.groupsFor(tenant, userId))];
  const seen = new Set(found.map((group) => group.id));
  let level: readonly DirectoryGroup[] = found;
  for (let round = 0; round < depth && level.length > 0; round += 1) {
    // oxlint-disable-next-line no-await-in-loop -- a level is read from the groups the level below found
    const above = await Promise.all(
      level.map((group) => Promise.resolve(store.groupsFor(tenant, group.id))),
    );
    const next: DirectoryGroup[] = [];
    for (const group of above.flat()) {
      if (!seen.has(group.id)) {
        seen.add(group.id);
        next.push(group);
      }
    }
    found.push(...next);
    level = next;
  }
  return found;
}

export function directoryMembershipSource(
  store: DirectoryStore,
  options: DirectoryMembershipSourceOptions = {},
): MembershipSource {
  const depth = nestedDepth(options.nestedGroups);
  return {
    async membershipsFor(principal, query): Promise<Membership[]> {
      const tenant = query.tenant;
      if (tenant === undefined || tenant === "") {
        return [];
      }
      let user: DirectoryUser | null;
      try {
        user = await findUser(store, tenant, principal.id, options.match);
      } catch {
        return [];
      }
      if (user === null || !user.active) {
        return [];
      }
      let groups: readonly DirectoryGroup[];
      try {
        groups = await groupsOf(store, tenant, user.id, depth);
      } catch {
        return [];
      }
      const memberships: Membership[] = [];
      for (const group of groups) {
        const mapped =
          group.roles ?? groupRolesFor(options.groupRoles, group.id);
        memberships.push(
          compact<Membership>({
            scope: "tenant",
            id: tenant,
            roles: allowedRoles(
              mapped,
              options.assignable,
              options.onUnknownRole,
            ),
            via: `group:${group.id}`,
            managedBy: "idp",
          }),
        );
      }
      return memberships;
    },
  };
}
