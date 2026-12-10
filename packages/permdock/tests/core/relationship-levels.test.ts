import { describe, expect, it } from "vitest";

import type { CustomRole, Membership } from "../../src/core/subject.ts";

import {
  allow,
  definePermissions,
  definePolicy,
  getPermDockSync,
  memoryCustomRoleSource,
  memoryRelationSource,
  relationshipGrants,
  relationshipLevels,
  resource,
  role,
} from "../../src/index.ts";

const rules = relationshipLevels({
  owner: "ownerId",
  relationships: {
    manager: { claim: "manager_ids" },
    subordinate: { claim: "report_ids" },
    team: { scope: "team", field: "teamId" },
    company: true,
  },
});

const permissions = definePermissions({
  doc: resource({
    id: "id",
    actions: ["read", "update"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
    levels: rules.levels,
  }),
});

const policy = definePolicy(permissions, {
  scopes: {
    tenant: { key: "orgId" },
    team: { key: "teamId", within: "tenant" },
  },
  roles: [
    role(
      "admin",
      [allow(permissions.doc.read), allow(permissions.doc.update)],
      { on: "tenant" },
    ),
    role("member", [], { on: "team" }),
  ],
  subject: (user: { readonly id: string } | null) =>
    user === null ? null : { id: user.id },
});

const memberships: readonly Membership[] = [
  { scope: "tenant", id: "acme", roles: ["viewer"] },
  { scope: "team", id: "t1", roles: ["member"], within: { tenant: "acme" } },
];

function permdockFor(custom: CustomRole) {
  return getPermDockSync(
    policy,
    {
      principal: {
        id: "u1",
        tenant: "acme",
        memberships,
        claims: { manager_ids: ["boss"], report_ids: ["r1"] },
      },
      context: {},
    },
    { tenant: "acme", customRoles: memoryCustomRoleSource([custom]) },
  );
}

const row = (extra: Record<string, unknown>) => ({
  id: "d",
  orgId: "acme",
  ownerId: "x",
  teamId: "t9",
  ...extra,
});

describe(relationshipLevels, () => {
  it("builds own, the declared relationships and unowned", () => {
    expect(Object.keys(rules.levels)).toStrictEqual([
      "own",
      "manager",
      "subordinate",
      "team",
      "company",
      "unowned",
    ]);
    expect(rules.declared).toStrictEqual([
      "manager",
      "subordinate",
      "team",
      "company",
    ]);
  });

  it("rejects an unknown relationship, a bare binding and a bad depth", () => {
    expect(() =>
      relationshipLevels({
        owner: "o",
        // SAFETY: a deliberately unknown relationship name.
        relationships: { cousin: true } as never,
      }),
    ).toThrow(/unknown relationship/u);
    expect(() =>
      relationshipLevels({ owner: "o", relationships: { team: true } }),
    ).toThrow(/only company takes true/u);
    expect(() =>
      relationshipLevels({
        owner: "o",
        relationships: {
          subordinate: {
            resource: "e",
            relation: "m",
            link: "l",
            field: "f",
            depth: 99,
          },
        },
      }),
    ).toThrow(/depth/u);
  });

  it("turns an access table into custom-role grants", () => {
    const grants = relationshipGrants({
      levels: rules,
      read: [permissions.doc.read],
      write: [permissions.doc.update],
      access: { subordinate: "full", team: "read", manager: "none" },
    });
    expect(grants).toStrictEqual([
      { permission: "doc.read", level: "subordinate" },
      { permission: "doc.update", level: "subordinate" },
      { permission: "doc.read", level: "team" },
      { permission: "doc.read", level: "unowned" },
      { permission: "doc.update", level: "unowned" },
    ]);
    expect(() =>
      relationshipGrants({
        levels: rules,
        read: [],
        write: [],
        access: { peer: "read" },
      }),
    ).toThrow(/not own or a declared relationship/u);
  });

  it("decides each relationship in process", () => {
    const custom: CustomRole = {
      tenant: "acme",
      name: "viewer",
      grants: relationshipGrants({
        levels: rules,
        read: [permissions.doc.read],
        write: [permissions.doc.update],
        access: { subordinate: "full", team: "read", manager: "none" },
      }),
    };
    const permdock = permdockFor(custom);
    const read = permissions.doc.read;
    const update = permissions.doc.update;
    expect(permdock.can(read, row({ ownerId: "r1" }))).toBe(true);
    expect(permdock.can(update, row({ ownerId: "r1" }))).toBe(true);
    expect(permdock.can(read, row({ teamId: "t1" }))).toBe(true);
    expect(permdock.can(update, row({ teamId: "t1" }))).toBe(false);
    expect(permdock.can(read, row({ ownerId: "boss" }))).toBe(false);
    expect(permdock.can(read, row({ ownerId: null }))).toBe(true);
    expect(permdock.can(read, row({ ownerId: "stranger" }))).toBe(false);
  });
});

describe("relationshipLevels over the manager chain", () => {
  const chain = relationshipLevels({
    owner: "ownerId",
    relationships: {
      subordinate: {
        resource: "employee",
        relation: "manager",
        link: "ownerEmployee",
        field: "ownerEmployeeId",
        depth: 3,
      },
    },
  });
  const graph = definePermissions({
    employee: resource({
      id: "id",
      actions: ["read"],
      parent: { field: "managerId", resource: "employee" },
      relations: { manager: { principal: "managerId" } },
    }),
    doc: resource({
      id: "id",
      actions: ["read"],
      links: {
        ownerEmployee: { field: "ownerEmployeeId", resource: "employee" },
      },
      relations: { org: { field: "orgId", memberOf: "tenant" } },
      levels: chain.levels,
    }),
  });
  const graphPolicy = definePolicy(graph, {
    scopes: { tenant: { key: "orgId" } },
    roles: [role("admin", [allow(graph.doc.read)], { on: "tenant" })],
    subject: (user: { readonly id: string } | null) =>
      user === null ? null : { id: user.id },
  });
  const people = memoryRelationSource(graph, {
    rows: {
      employee: [
        { id: "ceo", managerId: null },
        { id: "vp", managerId: "ceo" },
        { id: "lead", managerId: "vp" },
        { id: "dev", managerId: "lead" },
      ],
    },
  });

  function as(id: string) {
    return getPermDockSync(
      graphPolicy,
      {
        principal: {
          id,
          tenant: "acme",
          memberships: [{ scope: "tenant", id: "acme", roles: ["viewer"] }],
        },
        context: {},
      },
      {
        tenant: "acme",
        relations: people,
        customRoles: memoryCustomRoleSource([
          {
            tenant: "acme",
            name: "viewer",
            grants: relationshipGrants({
              levels: chain,
              read: [graph.doc.read],
              write: [],
              access: { subordinate: "read" },
            }),
          },
        ]),
      },
    );
  }

  const doc = { id: "d", orgId: "acme", ownerId: "u", ownerEmployeeId: "dev" };

  it("reaches a record whose owner reports to the viewer, within depth", () => {
    expect(as("lead").can(graph.doc.read, doc)).toBe(true);
    expect(as("ceo").can(graph.doc.read, doc)).toBe(true);
    expect(as("dev").can(graph.doc.read, doc)).toBe(false);
  });
});
