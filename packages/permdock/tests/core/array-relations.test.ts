import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import type { Membership, RelationSource } from "../../src/index.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { expandSnapshot } from "../../src/core/snapshot-compact.ts";
import {
  allow,
  authenticated,
  definePermissions,
  definePolicy,
  deny,
  getPermDockSync,
  inherit,
  memoryRelationSource,
  relation,
  resource,
  role,
  whoCan,
} from "../../src/index.ts";

type User = {
  readonly id: string;
  readonly kind?: "user" | "contact";
  readonly tenant?: string;
  readonly memberships: readonly Membership[];
};

const Team = z.object({ id: z.string() });
const Connection = z.object({
  id: z.string(),
  organizationId: z.string(),
  audience: z.enum(["organization", "members", "participants"]),
  blocked: z.boolean().optional(),
  userIds: z.array(z.string()).nullable().optional(),
  teamIds: z.array(z.string()).nullable().optional(),
});
const ChatThread = z.object({ id: z.string(), organizationId: z.string() });
const Thread = z.object({
  id: z.string(),
  organizationId: z.string(),
  connectionId: z.string(),
  chatThreadId: z.string(),
  restricted: z.boolean().optional(),
  blocked: z.boolean().optional(),
});
const Message = z.object({
  id: z.string(),
  organizationId: z.string(),
  threadId: z.string(),
});

const permissions = definePermissions({
  workspace: resource({
    actions: ["access"],
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
    },
  }),
  chat: resource({
    actions: ["read"],
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
    },
  }),
  team: resource(Team, {
    actions: ["read"],
    relations: {
      member: {
        edge: "team_members",
        object: "team_id",
        subject: "user_id",
        groups: {
          resources: {
            team: { relation: "member", subject: "member_team_id" },
          },
        },
      },
    },
  }),
  connection: resource(Connection, {
    actions: ["read", "manage", "audience", "audienceArray"],
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
      member: {
        edge: "connection_members",
        object: "connection_id",
        subject: "user_id",
        groups: {
          resources: { team: { relation: "member", subject: "team_id" } },
        },
      },
      userMember: { array: "userIds" },
      teamMember: {
        array: "teamIds",
        group: { resource: "team", relation: "member" },
      },
      arrayMember: { includes: ["userMember", "teamMember"] },
    },
  }),
  chatThread: resource(ChatThread, {
    actions: ["read"],
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
      participant: {
        edge: "chat_thread_participants",
        object: "thread_id",
        subject: "user_id",
        match: { kind: "user" },
      },
      teamParticipant: {
        edge: "chat_thread_participants",
        object: "thread_id",
        subject: false,
        match: { kind: "team" },
        groups: {
          resources: { team: { relation: "member", subject: "team_id" } },
        },
      },
      staffParticipant: { includes: ["participant", "teamParticipant"] },
      customerParticipant: {
        edge: "chat_thread_participants",
        object: "thread_id",
        subject: false,
        match: { kind: "customer" },
        groups: { scope: "customer", subject: "customer_id" },
      },
    },
  }),
  thread: resource(Thread, {
    actions: {
      read: { readOnly: true },
      readArray: { readOnly: true },
      customerRead: { readOnly: true },
    },
    parent: { field: "connectionId", resource: "connection" },
    links: {
      connection: { field: "connectionId", resource: "connection" },
      chatThread: { field: "chatThreadId", resource: "chatThread" },
    },
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
    },
    restricted: { field: "restricted", stops: ["parent", "connection"] },
  }),
  message: resource(Message, {
    actions: {
      read: { readOnly: true },
      readArray: { readOnly: true },
      readConnection: { readOnly: true },
      readConnectionArray: { readOnly: true },
      customerRead: { readOnly: true },
    },
    links: { thread: { field: "threadId", resource: "thread" } },
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
    },
  }),
});

const { workspace, chat, connection, chatThread, thread, message } =
  permissions;

const policy = definePolicy(permissions, {
  scopes: {
    organization: { key: "organizationId" },
    customer: { key: "customerId", within: "organization" },
  },
  roles: [
    role(
      "admin",
      [
        allow(workspace.access),
        allow(connection.read),
        allow(connection.manage),
      ],
      { on: "organization", for: ["staff"] },
    ),
    role(
      "integrationManager",
      [
        allow(workspace.access),
        allow(connection.read),
        allow(connection.manage),
      ],
      { on: "organization", for: ["staff"] },
    ),
    role(
      "chatReader",
      [
        allow(workspace.access),
        allow(chat.read),
        allow(connection.audience, { where: { audience: "organization" } }),
        allow(connection.audienceArray, {
          where: { audience: "organization" },
        }),
      ],
      { on: "organization", for: ["staff"] },
    ),
    role("staffMember", [allow(workspace.access)], {
      on: "organization",
      for: ["staff"],
    }),
    role("contact", [], { on: "customer", for: ["contact"] }),
  ],
  grants: [
    allow(connection.audience, {
      to: relation(connection, "member"),
      where: { audience: "members" },
      requires: workspace.access,
    }),
    allow(connection.audienceArray, {
      to: relation(connection, "arrayMember"),
      where: { audience: "members" },
      requires: workspace.access,
    }),
    deny(connection.audience, {
      to: authenticated(),
      where: { blocked: true },
    }),
    deny(connection.audienceArray, {
      to: authenticated(),
      where: { blocked: true },
    }),
    allow(thread.read, {
      to: inherit(connection.audience, { through: "parent" }),
    }),
    allow(thread.read, {
      to: relation(chatThread, "staffParticipant", { through: ["chatThread"] }),
      requires: workspace.access,
    }),
    allow(thread.readArray, {
      to: inherit(connection.audienceArray, { through: "parent" }),
    }),
    allow(thread.readArray, {
      to: relation(chatThread, "staffParticipant", { through: ["chatThread"] }),
      requires: workspace.access,
    }),
    deny(thread.read, { to: authenticated(), where: { blocked: true } }),
    deny(thread.readArray, { to: authenticated(), where: { blocked: true } }),
    allow(thread.customerRead, {
      to: relation(chatThread, "customerParticipant", {
        through: ["chatThread"],
      }),
    }),
    allow(message.read, { to: inherit(thread.read, { through: ["thread"] }) }),
    allow(message.readArray, {
      to: inherit(thread.readArray, { through: ["thread"] }),
    }),
    allow(message.readConnection, {
      to: inherit(connection.audience, { through: ["thread", "connection"] }),
    }),
    allow(message.readConnectionArray, {
      to: inherit(connection.audienceArray, {
        through: ["thread", "connection"],
      }),
    }),
    allow(message.customerRead, {
      to: relation(chatThread, "customerParticipant", {
        through: ["thread", "chatThread"],
      }),
    }),
  ],
  subject: (user: User) => ({
    id: user.id,
    ...(user.kind === undefined ? {} : { kind: user.kind }),
    ...(user.tenant === undefined ? {} : { tenant: user.tenant }),
    memberships: user.memberships,
  }),
});

const teams = [{ id: "t-parent" }, { id: "t-child" }, { id: "t-other" }];

const connections = [
  {
    id: "c-org",
    organizationId: "org-a",
    audience: "organization" as const,
    blocked: false,
    userIds: ["u-staff"],
    teamIds: ["t-parent"],
  },
  {
    id: "c-members",
    organizationId: "org-a",
    audience: "members" as const,
    blocked: false,
    userIds: ["u-listed", "u-listed", "u-revoked"],
    teamIds: ["t-parent"],
  },
  {
    id: "c-participants",
    organizationId: "org-a",
    audience: "participants" as const,
    blocked: false,
    // Stale audience entries after changing audience to participants must not grant access.
    userIds: ["u-listed", "u-reader"],
    teamIds: ["t-parent"],
  },
  {
    id: "c-blocked",
    organizationId: "org-a",
    audience: "members" as const,
    blocked: true,
    userIds: ["u-listed"],
    teamIds: ["t-parent"],
  },
  {
    id: "c-org-b",
    organizationId: "org-b",
    audience: "members" as const,
    blocked: false,
    userIds: ["u-mixed"],
    teamIds: [],
  },
];

const chatThreads = [
  { id: "ct-org", organizationId: "org-a" },
  { id: "ct-members", organizationId: "org-a" },
  { id: "ct-private", organizationId: "org-a" },
  { id: "ct-restricted", organizationId: "org-a" },
  { id: "ct-blocked-conn", organizationId: "org-a" },
  { id: "ct-blocked-thread", organizationId: "org-a" },
  { id: "ct-missing-conn", organizationId: "org-a" },
  { id: "ct-customer", organizationId: "org-a" },
  { id: "ct-org-b-cust", organizationId: "org-b" },
];

const threads = [
  {
    id: "th-org",
    organizationId: "org-a",
    connectionId: "c-org",
    chatThreadId: "ct-org",
    restricted: false,
    blocked: false,
  },
  {
    id: "th-members",
    organizationId: "org-a",
    connectionId: "c-members",
    chatThreadId: "ct-members",
    restricted: false,
    blocked: false,
  },
  {
    id: "th-private",
    organizationId: "org-a",
    connectionId: "c-participants",
    chatThreadId: "ct-private",
    restricted: false,
    blocked: false,
  },
  {
    id: "th-restricted",
    organizationId: "org-a",
    connectionId: "c-members",
    chatThreadId: "ct-restricted",
    restricted: true,
    blocked: false,
  },
  {
    id: "th-blocked-conn",
    organizationId: "org-a",
    connectionId: "c-blocked",
    chatThreadId: "ct-blocked-conn",
    restricted: false,
    blocked: false,
  },
  {
    id: "th-blocked-thread",
    organizationId: "org-a",
    connectionId: "c-members",
    chatThreadId: "ct-blocked-thread",
    restricted: false,
    blocked: true,
  },
  {
    id: "th-missing-conn",
    organizationId: "org-a",
    connectionId: "c-missing",
    chatThreadId: "ct-missing-conn",
    restricted: false,
    blocked: false,
  },
  {
    id: "th-customer",
    organizationId: "org-a",
    connectionId: "c-participants",
    chatThreadId: "ct-customer",
    restricted: false,
    blocked: false,
  },
  {
    id: "th-org-b-cust",
    organizationId: "org-b",
    connectionId: "c-org-b",
    chatThreadId: "ct-org-b-cust",
    restricted: false,
    blocked: false,
  },
];

const messages = threads.map((row) => ({
  id: `m-${row.id}`,
  organizationId: row.organizationId,
  threadId: row.id,
}));

const tables = {
  team_members: [
    { team_id: "t-parent", user_id: null, member_team_id: "t-child" },
    { team_id: "t-child", user_id: "u-nested", member_team_id: null },
    { team_id: "t-other", user_id: "u-team-participant", member_team_id: null },
  ],
  connection_members: [
    { connection_id: "c-org", user_id: "u-staff", team_id: null },
    { connection_id: "c-org", user_id: null, team_id: "t-parent" },
    { connection_id: "c-members", user_id: "u-listed", team_id: null },
    { connection_id: "c-members", user_id: "u-revoked", team_id: null },
    { connection_id: "c-members", user_id: null, team_id: "t-parent" },
    // Stale rows on a participants connection must not grant access.
    { connection_id: "c-participants", user_id: "u-listed", team_id: null },
    { connection_id: "c-participants", user_id: "u-reader", team_id: null },
    { connection_id: "c-participants", user_id: null, team_id: "t-parent" },
    { connection_id: "c-blocked", user_id: "u-listed", team_id: null },
    { connection_id: "c-blocked", user_id: null, team_id: "t-parent" },
    { connection_id: "c-org-b", user_id: "u-mixed", team_id: null },
  ],
  chat_thread_participants: [
    {
      thread_id: "ct-private",
      kind: "user",
      user_id: "u-participant",
      team_id: null,
      customer_id: null,
    },
    {
      thread_id: "ct-private",
      kind: "team",
      user_id: null,
      team_id: "t-other",
      customer_id: null,
    },
    {
      thread_id: "ct-restricted",
      kind: "user",
      user_id: "u-participant",
      team_id: null,
      customer_id: null,
    },
    {
      thread_id: "ct-customer",
      kind: "customer",
      // A stray user_id on a customer row must never admit that user as a staff participant.
      user_id: "u-admin",
      team_id: null,
      customer_id: "cust-a",
    },
    {
      thread_id: "ct-customer",
      kind: "customer",
      user_id: null,
      team_id: null,
      // Matches a principal id string on purpose: customer_id is a scope id, never a user id.
      customer_id: "u-impersonator",
    },
    {
      thread_id: "ct-org-b-cust",
      kind: "customer",
      user_id: null,
      team_id: null,
      customer_id: "cust-b",
    },
  ],
};

const relations = memoryRelationSource(permissions, {
  rows: {
    team: teams,
    connection: connections,
    chatThread: chatThreads,
    thread: threads,
    message: messages,
  },
  tables,
});

const users = {
  admin: {
    id: "u-admin",
    tenant: "org-a",
    memberships: [
      { scope: "organization", id: "org-a", roles: ["admin"], via: "staff" },
    ],
  },
  integrationManager: {
    id: "u-integ",
    tenant: "org-a",
    memberships: [
      {
        scope: "organization",
        id: "org-a",
        roles: ["integrationManager"],
        via: "staff",
      },
    ],
  },
  reader: {
    id: "u-reader",
    tenant: "org-a",
    memberships: [
      {
        scope: "organization",
        id: "org-a",
        roles: ["chatReader"],
        via: "staff",
      },
    ],
  },
  listed: {
    id: "u-listed",
    tenant: "org-a",
    memberships: [
      {
        scope: "organization",
        id: "org-a",
        roles: ["staffMember"],
        via: "staff",
      },
    ],
  },
  nestedTeam: {
    id: "u-nested",
    tenant: "org-a",
    memberships: [
      {
        scope: "organization",
        id: "org-a",
        roles: ["staffMember"],
        via: "staff",
      },
    ],
  },
  participant: {
    id: "u-participant",
    tenant: "org-a",
    memberships: [
      {
        scope: "organization",
        id: "org-a",
        roles: ["staffMember"],
        via: "staff",
      },
    ],
  },
  teamParticipant: {
    id: "u-team-participant",
    tenant: "org-a",
    memberships: [
      {
        scope: "organization",
        id: "org-a",
        roles: ["staffMember"],
        via: "staff",
      },
    ],
  },
  revoked: { id: "u-revoked", memberships: [] },
  impersonator: {
    id: "u-impersonator",
    tenant: "org-a",
    memberships: [
      {
        scope: "organization",
        id: "org-a",
        roles: ["staffMember"],
        via: "staff",
      },
    ],
  },
  contactA: {
    id: "u-contact-a",
    memberships: [
      {
        scope: "customer",
        id: "cust-a",
        within: { organization: "org-a" },
        roles: ["contact"],
        via: "contact",
      },
    ],
  },
  mixed: {
    id: "u-mixed",
    tenant: "org-a",
    memberships: [
      {
        scope: "organization",
        id: "org-a",
        roles: ["chatReader"],
        via: "staff",
      },
      {
        scope: "customer",
        id: "cust-b",
        within: { organization: "org-b" },
        roles: ["contact"],
        via: "contact",
      },
    ],
  },
} satisfies Record<string, User>;

async function visibleThreads(
  user: User,
  permission:
    | typeof thread.read
    | typeof thread.readArray
    | typeof thread.customerRead,
): Promise<readonly string[]> {
  const permdock = getPermDockSync(policy, user, { relations });
  await permdock.prefetchRelations(permission, threads);
  return threads
    .filter((row) => permdock.can(permission, row))
    .map((row) => row.id);
}

async function visibleMessages(
  user: User,
  permission:
    | typeof message.read
    | typeof message.readArray
    | typeof message.readConnection
    | typeof message.readConnectionArray
    | typeof message.customerRead,
): Promise<readonly string[]> {
  const permdock = getPermDockSync(policy, user, { relations });
  await permdock.prefetchRelations(permission, messages);
  return messages
    .filter((row) => permdock.can(permission, row))
    .map((row) => row.id);
}

describe("array-backed holder relations", () => {
  describe("validation", () => {
    it("rejects combining array with another relation kind", () => {
      expect(() =>
        definePermissions({
          channel: resource({
            actions: ["read"],
            relations: { bad: { array: "userIds", field: "ownerId" } },
          }),
        }),
      ).toThrow(/exactly one of field, edge, principal, array or includes/u);
    });

    it("rejects forbidden array and group keys", () => {
      expect(() =>
        definePermissions({
          channel: resource({
            actions: ["read"],
            relations: { bad: { array: "__proto__" } },
          }),
        }),
      ).toThrow(/forbidden/u);

      expect(() =>
        definePermissions({
          channel: resource({
            actions: ["read"],
            relations: { bad: { array: "" } },
          }),
        }),
      ).toThrow(/forbidden/u);

      expect(() =>
        definePermissions({
          team: resource({ actions: ["read"], relations: { member: "owner" } }),
          channel: resource({
            actions: ["read"],
            relations: {
              bad: {
                array: "teamIds",
                group: { resource: "team", relation: "constructor" },
              },
            },
          }),
        }),
      ).toThrow(/forbidden/u);
    });

    it("rejects undeclared, memberOf, self-targeting and cyclic array groups", () => {
      expect(() =>
        definePermissions({
          channel: resource({
            actions: ["read"],
            relations: {
              bad: {
                array: "teamIds",
                group: { resource: "team", relation: "member" },
              },
            },
          }),
        }),
      ).toThrow(/not declared/u);

      expect(() =>
        definePermissions({
          team: resource({
            actions: ["read"],
            relations: { org: { field: "orgId", memberOf: "organization" } },
          }),
          channel: resource({
            actions: ["read"],
            relations: {
              bad: {
                array: "teamIds",
                group: { resource: "team", relation: "org" },
              },
            },
          }),
        }),
      ).toThrow(/memberOf/u);

      expect(() =>
        definePermissions({
          team: resource({
            actions: ["read"],
            relations: {
              member: {
                array: "subTeamIds",
                group: { resource: "team", relation: "member" },
              },
            },
          }),
        }),
      ).toThrow(/cannot target its own resource/u);

      expect(() =>
        definePermissions({
          alpha: resource({
            actions: ["read"],
            relations: {
              member: {
                array: "betaIds",
                group: { resource: "beta", relation: "member" },
              },
            },
          }),
          beta: resource({
            actions: ["read"],
            relations: {
              member: {
                edge: "beta_members",
                groups: {
                  resources: {
                    alpha: { relation: "member", subject: "alpha_id" },
                  },
                },
              },
            },
          }),
        }),
      ).toThrow(/cycle across resources/u);
    });

    it("rejects relation(..., { at }) on an array relation", () => {
      const local = definePermissions({
        channel: resource({
          actions: ["read"],
          relations: { userMember: { array: "userIds" } },
        }),
        item: resource({
          actions: ["read"],
          parent: { field: "channelId", resource: "channel" },
        }),
      });
      expect(() =>
        definePolicy(local, {
          grants: [
            allow(local.item.read, {
              to: relation(local.channel, "userMember", {
                through: "parent",
                at: "createdAt",
              }),
            }),
          ],
          subject: (user: { readonly id: string }) => ({ id: user.id }),
        }),
      ).toThrow(/at needs a window/u);
    });
  });

  describe("parent audience and customer participant matrix", () => {
    it("matches typed membership rows and parent arrays identically across all modes", async () => {
      const expected: Record<keyof typeof users, readonly string[]> = {
        admin: [],
        integrationManager: [],
        reader: ["th-org"],
        listed: ["th-members"],
        nestedTeam: ["th-members"],
        participant: ["th-private", "th-restricted"],
        teamParticipant: ["th-private"],
        revoked: [],
        impersonator: [],
        contactA: [],
        mixed: ["th-org"],
      };

      for (const [name, user] of Object.entries(users)) {
        // SAFETY: Object.entries(users) yields only keys of the local users fixture.
        const key = name as keyof typeof users;
        expect(
          await visibleThreads(user, thread.read),
          `${name} rows`,
        ).toStrictEqual(expected[key]);
        expect(
          await visibleThreads(user, thread.readArray),
          `${name} array`,
        ).toStrictEqual(expected[key]);
        expect(
          await visibleMessages(user, message.read),
          `${name} messages rows`,
        ).toStrictEqual(expected[key].map((id) => `m-${id}`));
        expect(
          await visibleMessages(user, message.readArray),
          `${name} messages array`,
        ).toStrictEqual(expected[key].map((id) => `m-${id}`));
      }

      // Direct two-hop inheritance through ["thread", "connection"] follows the connection's audience directly.
      expect(
        await visibleMessages(users.listed, message.readConnection),
      ).toStrictEqual([
        "m-th-members",
        "m-th-restricted",
        "m-th-blocked-thread",
      ]);
      expect(
        await visibleMessages(users.listed, message.readConnectionArray),
      ).toStrictEqual([
        "m-th-members",
        "m-th-restricted",
        "m-th-blocked-thread",
      ]);
      expect(
        await visibleMessages(users.nestedTeam, message.readConnectionArray),
      ).toStrictEqual([
        "m-th-members",
        "m-th-restricted",
        "m-th-blocked-thread",
      ]);
      expect(
        await visibleMessages(users.admin, message.readConnectionArray),
      ).toStrictEqual([]);
    });

    it("keeps customer participant visibility separate and checks verified customer scope memberships", async () => {
      expect(await visibleThreads(users.contactA, thread.read)).toStrictEqual(
        [],
      );
      expect(
        await visibleThreads(users.contactA, thread.customerRead),
      ).toStrictEqual(["th-customer"]);
      expect(
        await visibleMessages(users.contactA, message.customerRead),
      ).toStrictEqual(["m-th-customer"]);

      // A staff user whose id happens to equal a customer_id gets no customer access.
      expect(
        await visibleThreads(users.impersonator, thread.customerRead),
      ).toStrictEqual([]);
      // An admin listed in a stray user_id column on a customer row gets no access.
      expect(
        await visibleThreads(users.admin, thread.customerRead),
      ).toStrictEqual([]);
      expect(await visibleThreads(users.admin, thread.read)).toStrictEqual([]);

      // Mixed identity: staff in org-a, contact for cust-b in org-b.
      expect(await visibleThreads(users.mixed, thread.read)).toStrictEqual([
        "th-org",
      ]);
      expect(
        await visibleThreads(users.mixed, thread.customerRead),
      ).toStrictEqual(["th-org-b-cust"]);
      expect(
        await visibleMessages(users.mixed, message.customerRead),
      ).toStrictEqual(["m-th-org-b-cust"]);
    });
  });

  describe("edge cases, caching, snapshots, whoCan and where()", () => {
    it("handles null, empty, duplicate and malformed array fields fail-closed", () => {
      const local = definePermissions({
        channel: resource({
          actions: ["read"],
          relations: { members: { array: "userIds" } },
        }),
      });
      const localPolicy = definePolicy(local, {
        grants: [
          allow(local.channel.read, { to: relation(local.channel, "members") }),
        ],
        subject: (user: { readonly id: string }) => ({ id: user.id }),
      });
      const rows = [
        { id: "c-null", userIds: null },
        { id: "c-missing" },
        { id: "c-empty", userIds: [] },
        { id: "c-not-array", userIds: "u1" },
        { id: "c-mixed", userIds: [null, "", {}, true, "u1", "u1", 42] },
      ];
      const source = memoryRelationSource(local, { rows: { channel: rows } });
      const u1 = getPermDockSync(
        localPolicy,
        { id: "u1" },
        { relations: source },
      );
      expect(
        rows.filter((row) => u1.can(local.channel.read, row)).map((r) => r.id),
      ).toStrictEqual(["c-mixed"]);

      const u42 = getPermDockSync(
        localPolicy,
        { id: "42" },
        { relations: source },
      );
      expect(
        rows.filter((row) => u42.can(local.channel.read, row)).map((r) => r.id),
      ).toStrictEqual(["c-mixed"]);

      const nobody = getPermDockSync(
        localPolicy,
        { id: "" },
        { relations: source },
      );
      expect(
        rows.filter((row) => nobody.can(local.channel.read, row)),
      ).toStrictEqual([]);
    });

    it("caches relation reads per instance and denies when RelationSource is missing or throws", () => {
      const related = vi.fn<RelationSource["related"]>((query) =>
        relations.related(query),
      );
      const spySource: RelationSource = {
        ancestors: (query) => relations.ancestors(query),
        related,
        row: (query) => relations.row?.(query) ?? null,
      };
      const row = connections[1];
      expect(row).toBeDefined();
      const first = getPermDockSync(policy, users.listed, {
        relations: spySource,
      });
      expect(first.can(connection.audienceArray, row)).toBe(true);
      const callsAfterFirst = related.mock.calls.length;
      expect(first.can(connection.audienceArray, row)).toBe(true);
      expect(related.mock.calls.length).toBe(callsAfterFirst);

      // A new instance starts with an empty cache.
      const second = getPermDockSync(policy, users.listed, {
        relations: spySource,
      });
      expect(second.can(connection.audienceArray, row)).toBe(true);
      expect(related.mock.calls.length).toBeGreaterThan(callsAfterFirst);

      // Missing RelationSource fails closed with relation-unavailable.
      const noSource = getPermDockSync(policy, users.listed);
      const missingDecision = noSource.decide(connection.audienceArray, row);
      expect(missingDecision.outcome).toBe("denied");
      if (missingDecision.outcome === "denied") {
        expect(missingDecision.denials).toContainEqual(
          expect.objectContaining({ reason: "relation-unavailable" }),
        );
      }

      // Throwing RelationSource fails closed with relation-unavailable.
      const throwing = getPermDockSync(policy, users.listed, {
        relations: {
          ancestors: () => ({ ancestors: [] }),
          related: () => {
            throw new Error("boom");
          },
        },
      });
      const throwDecision = throwing.decide(connection.audienceArray, row);
      expect(throwDecision.outcome).toBe("denied");
      if (throwDecision.outcome === "denied") {
        expect(throwDecision.denials).toContainEqual(
          expect.objectContaining({ reason: "relation-unavailable" }),
        );
      }
    });

    it("keeps array relation grants server-only in snapshots and lists holders in whoCan()", async () => {
      const permdock = getPermDockSync(policy, users.listed, { relations });
      const snap = expandSnapshot(permdock.snapshot());
      const arrayAllows = snap.grants.filter(
        (grant) =>
          grant.permission === "connection.audienceArray" &&
          grant.effect === "allow",
      );
      expect(arrayAllows.length).toBeGreaterThan(0);
      expect(arrayAllows.every((grant) => grant.portable === false)).toBe(true);

      const client = fromSnapshot(permdock.snapshot());
      const clientDecision = client.decide(
        connection.audienceArray,
        connections[1],
      );
      expect(clientDecision.outcome).toBe("denied");
      if (clientDecision.outcome === "denied") {
        expect(clientDecision.denials).toContainEqual(
          expect.objectContaining({ reason: "opaque-condition" }),
        );
      }

      const local = definePermissions({
        team: resource(Team, {
          actions: ["read"],
          relations: {
            member: {
              edge: "team_members",
              object: "team_id",
              subject: "user_id",
              groups: {
                resources: {
                  team: { relation: "member", subject: "member_team_id" },
                },
              },
            },
          },
        }),
        channel: resource({
          actions: ["read"],
          relations: {
            userMember: { array: "userIds" },
            teamMember: {
              array: "teamIds",
              group: { resource: "team", relation: "member" },
            },
            member: { includes: ["userMember", "teamMember"] },
          },
        }),
      });
      const localPolicy = definePolicy(local, {
        grants: [
          allow(local.channel.read, { to: relation(local.channel, "member") }),
        ],
        subject: (user: { readonly id: string }) => ({ id: user.id }),
      });
      const localRow = {
        id: "ch-1",
        userIds: ["u-direct"],
        teamIds: ["t-parent"],
      };
      const localSource = memoryRelationSource(local, {
        rows: { team: teams, channel: [localRow] },
        tables: { team_members: tables.team_members },
      });
      const checker = getPermDockSync(
        localPolicy,
        { id: "u-direct" },
        { relations: localSource },
      );
      const listed = await whoCan(checker, local.channel.read, localRow);
      expect(listed.complete).toBe(true);
      expect(
        listed.holders.map((h) => h.principal.id).toSorted(),
      ).toStrictEqual(["u-direct", "u-nested"]);
      expect(listed.holders.every((h) => h.via[0]?.kind === "relation")).toBe(
        true,
      );
    });

    it("compiles array relation grants in where() and keeps inherit() partial", () => {
      const permdock = getPermDockSync(policy, users.listed, { relations });
      const arrayWhere = permdock.where(connection.audienceArray);
      expect(arrayWhere.partial).toBe(false);

      const inheritWhere = permdock.where(thread.readArray);
      expect(inheritWhere.partial).toBe(true);
    });
  });
});
