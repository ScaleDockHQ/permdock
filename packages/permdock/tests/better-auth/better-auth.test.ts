import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  betterAuthCustomRoleSource,
  onRoleChange,
  rolesFromAccessControl,
  subjectFromBetterAuth,
} from "../../src/better-auth/index.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { memoryDecisionSink } from "../../src/core/sink.ts";
import {
  testCustomRoleSource,
  testSubjectResolver,
} from "../../src/testing/conformance/identity.ts";

const Post = z.object({ id: z.string(), authorId: z.string() });

const permissions = definePermissions({
  post: resource(Post, {
    id: "id",
    actions: ["read", "update", "delete"],
    collection: ["create"],
  }),
});

const session = {
  user: {
    id: "user-1",
    email: "ada@example.com",
    name: "Ada",
    image: "https://example.com/ada.png",
    role: "support",
    plan: "pro",
  },
  session: {
    id: "sess-1",
    activeOrganizationId: "o_acme",
    expiresAt: new Date("2026-01-01T00:00:00.000Z"),
  },
  members: [
    { organizationId: "o_acme", role: "member,billing-admin" },
    { organizationId: "o_other", role: "admin" },
  ],
  teamMembers: [{ organizationId: "o_acme", teamId: "t_design", role: "lead" }],
};

// Response shapes documented by the Better Auth organization plugin
// (`listOrganizations`, `listMembers`, `getActiveMember`, `listUserTeams`).
const ORGANIZATIONS = [
  {
    id: "o_acme",
    name: "Acme",
    slug: "acme",
    createdAt: "2026-01-01T00:00:00.000Z",
  },
  {
    id: "o_globex",
    name: "Globex",
    slug: "globex",
    createdAt: "2026-01-02T00:00:00.000Z",
  },
];

function member(
  id: string,
  organizationId: string,
  userId: string,
  role: string,
) {
  return {
    id,
    organizationId,
    userId,
    role,
    createdAt: "2026-01-01T00:00:00.000Z",
    user: {
      id: userId,
      name: userId,
      email: `${userId}@example.com`,
      image: null,
    },
  };
}

const ACME_MEMBERS = {
  members: [
    member("m_1", "o_acme", "u_alice", "owner"),
    member("m_2", "o_acme", "u_bob", "member"),
  ],
  total: 2,
};

const GLOBEX_MEMBERS = {
  members: [
    member("m_3", "o_globex", "u_carol", "owner"),
    member("m_4", "o_globex", "u_bob", "admin"),
  ],
  total: 2,
};

const USER_TEAMS = [
  {
    id: "t_design",
    name: "Design",
    organizationId: "o_acme",
    createdAt: "2026-01-01T00:00:00.000Z",
  },
];

describe(subjectFromBetterAuth, () => {
  it("never throws and fails closed to anonymous", async () => {
    await expect(
      subjectFromBetterAuth(null, { auth: {} }),
    ).resolves.toMatchObject({ principal: null });
    await expect(
      subjectFromBetterAuth(undefined, { auth: {} }),
    ).resolves.toMatchObject({ principal: null });
    await expect(
      subjectFromBetterAuth({ cookie: "raw" }, { auth: {} }),
    ).resolves.toMatchObject({ principal: null });
    await expect(
      subjectFromBetterAuth({ user: { name: "no-id" } }, { auth: {} }),
    ).resolves.toMatchObject({ principal: null });
  });

  it("maps session identity, global admin role, org and team memberships", async () => {
    const subject = await subjectFromBetterAuth(session, { auth: {} });
    expect(subject.principal?.id).toBe("user-1");
    expect(subject.principal?.tenant).toBe("o_acme");
    expect(subject.principal?.roles).toStrictEqual(["support"]);
    expect(subject.principal?.email).toBe("ada@example.com");
    expect(subject.session).toBe("sess-1");
    expect(subject.expiresAt).toBe(1_767_225_600);
    expect(subject.principal?.memberships).toStrictEqual([
      { scope: "tenant", id: "o_acme", roles: ["member", "billing-admin"] },
      { scope: "tenant", id: "o_other", roles: ["admin"] },
      {
        within: { tenant: "o_acme" },
        scope: "team",
        id: "t_design",
        roles: ["lead"],
        via: "team:t_design",
      },
    ]);
    expect(subject.principal?.claims).toBeUndefined();
  });

  it("copies additional fields into claims only through a schema", async () => {
    const subject = await subjectFromBetterAuth(session, {
      auth: {},
      schema: z.object({ plan: z.string() }),
    });
    expect(subject.principal?.claims).toStrictEqual({ plan: "pro" });
  });

  it("limits memberships to the active organization when requested", async () => {
    const subject = await subjectFromBetterAuth(session, {
      auth: {},
      memberships: "active",
    });
    expect(subject.principal?.memberships).toStrictEqual([
      { scope: "tenant", id: "o_acme", roles: ["member", "billing-admin"] },
      {
        within: { tenant: "o_acme" },
        scope: "team",
        id: "t_design",
        roles: ["lead"],
        via: "team:t_design",
      },
    ]);
  });

  it("loads only the signed-in member from organization plugin responses", async () => {
    const calls: unknown[] = [];
    const subject = await subjectFromBetterAuth(
      { user: { id: "u_bob" }, session: { activeOrganizationId: "o_acme" } },
      {
        auth: {
          api: {
            listOrganizations: async () => ORGANIZATIONS,
            listMembers: async (args) => {
              calls.push(args?.query);
              return args?.query?.organizationId === "o_acme"
                ? ACME_MEMBERS
                : GLOBEX_MEMBERS;
            },
            listUserTeams: async () => USER_TEAMS,
          },
        },
      },
    );
    expect(subject.principal?.memberships).toStrictEqual([
      { scope: "tenant", id: "o_acme", roles: ["member"] },
      { scope: "tenant", id: "o_globex", roles: ["admin"] },
    ]);
    expect(calls).toContainEqual(
      expect.objectContaining({
        organizationId: "o_acme",
        filterField: "userId",
        filterOperator: "eq",
        filterValue: "u_bob",
      }),
    );
  });

  it("reads every membership with one adapter query instead of one call per organization", async () => {
    const queries: unknown[] = [];
    let listed = 0;
    const subject = await subjectFromBetterAuth(
      { user: { id: "u_bob" }, session: { activeOrganizationId: "o_acme" } },
      {
        auth: {
          $context: Promise.resolve({
            adapter: {
              findMany: async (query) => {
                queries.push(query);
                return [
                  { userId: "u_bob", organizationId: "o_acme", role: "member" },
                  {
                    userId: "u_bob",
                    organizationId: "o_globex",
                    role: "admin",
                  },
                  { userId: "u_eve", organizationId: "o_acme", role: "owner" },
                ];
              },
            },
          }),
          api: {
            listOrganizations: async () => {
              listed += 1;
              return ORGANIZATIONS;
            },
          },
        },
      },
    );
    expect(subject.principal?.memberships).toStrictEqual([
      { scope: "tenant", id: "o_acme", roles: ["member"] },
      { scope: "tenant", id: "o_globex", roles: ["admin"] },
    ]);
    expect(queries).toStrictEqual([
      {
        model: "member",
        where: [{ field: "userId", value: "u_bob" }],
        limit: 5000,
      },
    ]);
    expect(listed).toBe(0);
  });

  it("falls back to the organization API when the adapter query fails", async () => {
    const subject = await subjectFromBetterAuth(
      { user: { id: "u_bob" }, session: { activeOrganizationId: "o_acme" } },
      {
        auth: {
          $context: Promise.reject(new Error("no adapter")),
          api: {
            listOrganizations: async () => ORGANIZATIONS,
            listMembers: async (args) =>
              args?.query?.organizationId === "o_acme"
                ? ACME_MEMBERS
                : GLOBEX_MEMBERS,
          },
        },
      },
    );
    expect(subject.principal?.memberships).toStrictEqual([
      { scope: "tenant", id: "o_acme", roles: ["member"] },
      { scope: "tenant", id: "o_globex", roles: ["admin"] },
    ]);
  });

  it("uses getActiveMember for the active organization", async () => {
    const subject = await subjectFromBetterAuth(
      { user: { id: "u_bob" }, session: { activeOrganizationId: "o_acme" } },
      {
        auth: {
          api: {
            getActiveMember: async () => ACME_MEMBERS.members[1],
            listMembers: async () => ACME_MEMBERS,
          },
        },
        memberships: "active",
      },
    );
    expect(subject.principal?.memberships).toStrictEqual([
      { scope: "tenant", id: "o_acme", roles: ["member"] },
    ]);
  });

  it("drops member rows that belong to another user", async () => {
    const subject = await subjectFromBetterAuth(
      { user: { id: "u_bob" }, session: { activeOrganizationId: "o_acme" } },
      {
        auth: { api: { getActiveMember: async () => ACME_MEMBERS.members[0] } },
        memberships: "active",
      },
    );
    expect(subject.principal?.memberships).toStrictEqual([]);
    const injected = await subjectFromBetterAuth(
      {
        user: { id: "u_bob" },
        session: {},
        members: [
          { organizationId: "o_acme", userId: "u_alice", role: "owner" },
        ],
      },
      { auth: {} },
    );
    expect(injected.principal?.memberships).toStrictEqual([]);
  });

  it("skips one organization whose lookup fails and keeps the rest", async () => {
    const subject = await subjectFromBetterAuth(
      { user: { id: "u_bob" }, session: {} },
      {
        auth: {
          api: {
            listOrganizations: async () => ORGANIZATIONS,
            listMembers: async (args) => {
              if (args?.query?.organizationId === "o_acme") {
                throw new Error("unavailable");
              }
              return GLOBEX_MEMBERS;
            },
          },
        },
      },
    );
    expect(subject.principal?.memberships).toStrictEqual([
      { scope: "tenant", id: "o_globex", roles: ["admin"] },
    ]);
  });

  it("drops extra fields when the schema fails and never uses profile fields", async () => {
    const subject = await subjectFromBetterAuth(session, {
      auth: {},
      schema: z.object({ plan: z.number() }),
    });
    expect(subject.principal?.id).toBe("user-1");
    expect(subject.principal?.claims).toBeUndefined();
  });

  it("drops undeclared global roles when declared is set", async () => {
    const subject = await subjectFromBetterAuth(session, {
      auth: {},
      declared: ["admin"],
    });
    expect(subject.principal?.roles).toStrictEqual([]);
  });

  it("treats a thrown membership source as no memberships", async () => {
    const subject = await subjectFromBetterAuth(
      { user: { id: "user-3", role: "support" }, session: {} },
      {
        auth: {
          api: {
            listOrganizations: async () => {
              throw new Error("unavailable");
            },
          },
        },
      },
    );
    expect(subject.principal?.id).toBe("user-3");
    expect(subject.principal?.memberships).toStrictEqual([]);
  });
});

describe(rolesFromAccessControl, () => {
  it("maps matching statements and reports unmatched pairs", () => {
    const seeded = rolesFromAccessControl(
      {
        ac: {},
        roles: {
          member: { statements: { post: ["read", "create"] } },
          admin: { statements: { post: ["read", "delete"], ghost: ["haunt"] } },
        },
      },
      permissions,
      { on: "tenant" },
    );
    expect(seeded.map((item) => item.name)).toStrictEqual(["member", "admin"]);
    expect(
      seeded[0]?.grants.map((grant) => grant.permission.key),
    ).toStrictEqual(["post.read", "post.create"]);
    expect(seeded[0]?.grants[0]?.scope).toBe("tenant");
    expect(seeded.unmatched).toStrictEqual([
      { role: "admin", resource: "ghost", action: "haunt" },
    ]);
  });
});

describe("betterAuthCustomRoleSource conformance", () => {
  testCustomRoleSource(
    betterAuthCustomRoleSource(
      {
        api: {
          listOrganizationRoles: async () => [
            { role: "billing-admin", permission: { post: ["read", "create"] } },
          ],
        },
      },
      {
        assignable: [
          { name: "member", statements: { post: ["read", "create"] } },
        ],
      },
    ),
    { tenant: "o_acme", declared: ["member"] },
  );
});

describe("subjectFromBetterAuth conformance", () => {
  testSubjectResolver(
    (input: unknown) => subjectFromBetterAuth(input, { auth: { api: {} } }),
    { invalid: { user: "not a user" } },
  );
});

describe(betterAuthCustomRoleSource, () => {
  it("includes declared assignable roles whose statements the dynamic role covers", async () => {
    const source = betterAuthCustomRoleSource(
      {
        api: {
          listOrganizationRoles: async () => [
            {
              role: "billing-admin",
              permission: { post: ["read", "create", "update"] },
            },
            { role: "mystery", permission: { ghost: ["haunt"] } },
          ],
        },
      },
      {
        assignable: [
          { name: "member", statements: { post: ["read", "create"] } },
          {
            name: "editor",
            statements: { post: ["read", "create", "update"] },
          },
        ],
      },
    );
    await expect(source.rolesFor("o_acme")).resolves.toStrictEqual([
      {
        tenant: "o_acme",
        name: "billing-admin",
        includes: ["member", "editor"],
      },
      { tenant: "o_acme", name: "mystery", includes: [] },
    ]);
    expect(source.assignable?.("o_acme")).toStrictEqual(["member", "editor"]);
  });

  it("resolves to nothing when the organization role API throws", async () => {
    const source = betterAuthCustomRoleSource({
      api: {
        listOrganizationRoles: async () => {
          throw new Error("down");
        },
      },
    });
    await expect(source.rolesFor("o_acme")).resolves.toStrictEqual([]);
  });

  const assignable = [
    { name: "member", statements: { post: ["read", "create"] } },
  ];
  const stored = [
    {
      organizationId: "o_acme",
      role: "billing-admin",
      permission: '{"post":["read","create"]}',
    },
    {
      organizationId: "o_beta",
      role: "viewer",
      permission: '{"post":["read"]}',
    },
    { organizationId: "o_other", role: "stray", permission: "{}" },
    { organizationId: "o_beta", role: "broken", permission: "{" },
    { role: "nowhere", permission: "{}" },
  ];

  it("reads the roles of several organizations in one adapter read", async () => {
    const queries: unknown[] = [];
    const source = betterAuthCustomRoleSource(
      {
        $context: Promise.resolve({
          adapter: {
            findMany: async (query) => {
              queries.push(query);
              return stored;
            },
          },
        }),
        api: {
          listOrganizationRoles: async () => {
            throw new Error("not read");
          },
        },
      },
      { assignable },
    );
    await expect(
      source.rolesForMany?.(["o_acme", "o_beta", "o_acme"]),
    ).resolves.toStrictEqual([
      { tenant: "o_acme", name: "billing-admin", includes: ["member"] },
      { tenant: "o_beta", name: "viewer", includes: [] },
      { tenant: "o_beta", name: "broken", includes: [] },
    ]);
    expect(queries).toStrictEqual([
      {
        model: "organizationRole",
        where: [
          {
            field: "organizationId",
            value: ["o_acme", "o_beta"],
            operator: "in",
          },
        ],
        limit: 5000,
      },
    ]);
    await expect(source.rolesForMany?.([])).resolves.toStrictEqual([]);
    expect(queries).toHaveLength(1);
  });

  it("reads each organization through the role API when the adapter cannot answer", async () => {
    const api = {
      listOrganizationRoles: async (args?: {
        readonly query?: { readonly organizationId?: string };
      }) => [
        {
          role: `auditor-${args?.query?.organizationId ?? ""}`,
          permission: { post: ["read"] },
        },
      ],
    };
    const expected = [
      { tenant: "o_acme", name: "auditor-o_acme", includes: [] },
      { tenant: "o_beta", name: "auditor-o_beta", includes: [] },
    ];
    await expect(
      betterAuthCustomRoleSource({ api }).rolesForMany?.(["o_acme", "o_beta"]),
    ).resolves.toStrictEqual(expected);
    const throwing = betterAuthCustomRoleSource({
      $context: Promise.resolve({
        adapter: {
          findMany: async () => {
            throw new Error("down");
          },
        },
      }),
      api,
    });
    await expect(
      throwing.rolesForMany?.(["o_acme", "o_beta"]),
    ).resolves.toStrictEqual(expected);
    const full = betterAuthCustomRoleSource({
      $context: Promise.resolve({
        adapter: {
          findMany: async () => Array.from({ length: 5000 }, () => stored[0]),
        },
      }),
      api,
    });
    await expect(
      full.rolesForMany?.(["o_acme", "o_beta"]),
    ).resolves.toStrictEqual(expected);
  });
});

describe("betterAuthCustomRoleSource conformance over the adapter", () => {
  const roles: Readonly<Record<string, string>> = {
    o_acme: "billing-admin",
    o_beta: "viewer",
  };
  testCustomRoleSource(
    betterAuthCustomRoleSource(
      {
        $context: Promise.resolve({
          adapter: {
            findMany: async () =>
              Object.entries(roles).map(([organizationId, role]) => ({
                organizationId,
                role,
                permission: '{"post":["read","create"]}',
              })),
          },
        }),
        api: {
          listOrganizationRoles: async (args) => [
            {
              role: roles[args?.query?.organizationId ?? ""],
              permission: { post: ["read", "create"] },
            },
          ],
        },
      },
      {
        assignable: [
          { name: "member", statements: { post: ["read", "create"] } },
        ],
      },
    ),
    { tenant: "o_acme", tenants: ["o_beta"], declared: ["member"] },
  );
});

describe(onRoleChange, () => {
  it("forwards the Better Auth hook payload to the refresh callback", async () => {
    const seen: unknown[] = [];
    const hook = onRoleChange((event) => {
      seen.push(event);
    });
    await hook({ userId: "user-1", organizationId: "o_acme" });
    expect(seen).toStrictEqual([
      { userId: "user-1", organizationId: "o_acme" },
    ]);
  });

  it("writes a membership event when a sink is given", async () => {
    const sink = memoryDecisionSink();
    const hook = onRoleChange(() => undefined, { sink });
    await hook({
      userId: "user-1",
      organizationId: "o_acme",
      previousRole: "member",
      role: "admin",
      teamId: "t_1",
      by: { id: "admin-1", kind: "user" },
    });
    expect(sink.events()).toStrictEqual([
      expect.objectContaining({
        type: "membership",
        source: "better-auth",
        operation: "changed",
        principal: { id: "user-1" },
        scope: "team",
        id: "t_1",
        within: { tenant: "o_acme" },
        roles: { added: ["admin"], removed: ["member"] },
        by: { id: "admin-1", kind: "user" },
      }),
    ]);
  });
});
