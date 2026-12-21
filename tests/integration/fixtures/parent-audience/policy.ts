import type { Membership } from "permdock";

import {
  allow,
  authenticated,
  definePermissions,
  definePolicy,
  deny,
  inherit,
  memoryRelationSource,
  relation,
  resource,
  role,
} from "permdock";
import { z } from "zod";

export type AudienceUser = {
  readonly id: string;
  readonly name: string;
  readonly tenant?: string;
  readonly memberships: readonly Membership[];
};

const uuid = (n: number): string =>
  `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;

export const IDS = {
  orgA: uuid(100),
  orgB: uuid(200),
  custA: uuid(301),
  custB: uuid(302),
  admin: uuid(1),
  integrationManager: uuid(2),
  chatReader: uuid(3),
  listed: uuid(4),
  nestedTeam: uuid(5),
  participant: uuid(6),
  teamParticipant: uuid(7),
  revokedStaff: uuid(8),
  impersonator: uuid(9),
  contactA: uuid(10),
  revokedContact: uuid(11),
  mixed: uuid(12),
  connOrg: uuid(1001),
  connMembers: uuid(1002),
  connParticipants: uuid(1003),
  connBlocked: uuid(1004),
  connNullArrays: uuid(1005),
  connOrgB: uuid(1006),
  ctOrg: uuid(2001),
  ctMembers: uuid(2002),
  ctPrivate: uuid(2003),
  ctRestricted: uuid(2004),
  ctBlockedConn: uuid(2005),
  ctBlockedThread: uuid(2006),
  ctNullParent: uuid(2007),
  ctNullArrays: uuid(2008),
  ctCustomerA: uuid(2009),
  ctCustomerB: uuid(2010),
  thOrg: uuid(3001),
  thMembers: uuid(3002),
  thPrivate: uuid(3003),
  thRestricted: uuid(3004),
  thBlockedConn: uuid(3005),
  thBlockedThread: uuid(3006),
  thNullParent: uuid(3007),
  thNullArrays: uuid(3008),
  thCustomerA: uuid(3009),
  thCustomerB: uuid(3010),
  msgOrg: uuid(4001),
  msgMembers: uuid(4002),
  msgPrivate: uuid(4003),
  msgRestricted: uuid(4004),
  msgBlockedConn: uuid(4005),
  msgBlockedThread: uuid(4006),
  msgNullParent: uuid(4007),
  msgNullArrays: uuid(4008),
  msgCustomerA: uuid(4009),
  msgCustomerB: uuid(4010),
} as const;

export const TEAMS = { parent: 101, child: 102, other: 103 } as const;

const Team = z.object({ id: z.number() });
const Connection = z.object({
  id: z.string(),
  organization_id: z.string(),
  audience: z.enum(["organization", "members", "participants"]),
  blocked: z.boolean(),
  user_ids: z.array(z.string().nullable()).nullable(),
  team_ids: z.array(z.number().nullable()).nullable(),
});
const ChatThread = z.object({ id: z.string(), organization_id: z.string() });
const Thread = z.object({
  id: z.string(),
  organization_id: z.string(),
  connection_id: z.string().nullable(),
  chat_thread_id: z.string(),
  restricted: z.boolean(),
  blocked: z.boolean(),
});
const Message = z.object({
  id: z.string(),
  organization_id: z.string(),
  thread_id: z.string(),
});

export const permissions = definePermissions({
  workspace: resource({
    actions: ["access"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  chat: resource({
    actions: ["read"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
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
    actions: {
      read: { readOnly: true },
      manage: {},
      audience: { readOnly: true },
      audienceArray: { readOnly: true },
    },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
      member: {
        edge: "connection_members",
        object: "connection_id",
        subject: "user_id",
        groups: {
          resources: { team: { relation: "member", subject: "team_id" } },
        },
      },
      userMember: { array: "user_ids" },
      teamMember: {
        array: "team_ids",
        group: { resource: "team", relation: "member" },
      },
      arrayMember: { includes: ["userMember", "teamMember"] },
    },
  }),
  chatThread: resource(ChatThread, {
    actions: { read: { readOnly: true } },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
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
    actions: { read: { readOnly: true }, customerRead: { readOnly: true } },
    parent: { field: "connection_id", resource: "connection" },
    links: {
      connection: { field: "connection_id", resource: "connection" },
      chatThread: { field: "chat_thread_id", resource: "chatThread" },
    },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
    restricted: { field: "restricted", stops: ["parent", "connection"] },
  }),
  arrayThread: resource(Thread, {
    actions: { read: { readOnly: true }, customerRead: { readOnly: true } },
    parent: { field: "connection_id", resource: "connection" },
    links: {
      connection: { field: "connection_id", resource: "connection" },
      chatThread: { field: "chat_thread_id", resource: "chatThread" },
    },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
    restricted: { field: "restricted", stops: ["parent", "connection"] },
  }),
  message: resource(Message, {
    actions: {
      read: { readOnly: true },
      readConnection: { readOnly: true },
      customerRead: { readOnly: true },
    },
    links: { thread: { field: "thread_id", resource: "thread" } },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
  arrayMessage: resource(Message, {
    actions: {
      read: { readOnly: true },
      readConnection: { readOnly: true },
      customerRead: { readOnly: true },
    },
    links: { thread: { field: "thread_id", resource: "arrayThread" } },
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});

const {
  workspace,
  chat,
  connection,
  chatThread,
  thread,
  arrayThread,
  message,
  arrayMessage,
} = permissions;

export const policy = definePolicy(permissions, {
  scopes: {
    organization: { key: "organization_id" },
    customer: { key: "customer_id", within: "organization" },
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
    deny(thread.read, { to: authenticated(), where: { blocked: true } }),
    allow(thread.customerRead, {
      to: relation(chatThread, "customerParticipant", {
        through: ["chatThread"],
      }),
    }),
    allow(arrayThread.read, {
      to: inherit(connection.audienceArray, { through: "parent" }),
    }),
    allow(arrayThread.read, {
      to: relation(chatThread, "staffParticipant", { through: ["chatThread"] }),
      requires: workspace.access,
    }),
    deny(arrayThread.read, { to: authenticated(), where: { blocked: true } }),
    allow(arrayThread.customerRead, {
      to: relation(chatThread, "customerParticipant", {
        through: ["chatThread"],
      }),
    }),
    allow(message.read, { to: inherit(thread.read, { through: ["thread"] }) }),
    allow(message.readConnection, {
      to: inherit(connection.audience, { through: ["thread", "connection"] }),
    }),
    allow(message.customerRead, {
      to: relation(chatThread, "customerParticipant", {
        through: ["thread", "chatThread"],
      }),
    }),
    allow(arrayMessage.read, {
      to: inherit(arrayThread.read, { through: ["thread"] }),
    }),
    allow(arrayMessage.readConnection, {
      to: inherit(connection.audienceArray, {
        through: ["thread", "connection"],
      }),
    }),
    allow(arrayMessage.customerRead, {
      to: relation(chatThread, "customerParticipant", {
        through: ["thread", "chatThread"],
      }),
    }),
  ],
  subject: (user: AudienceUser) => ({
    id: user.id,
    ...(user.tenant === undefined ? {} : { tenant: user.tenant }),
    memberships: user.memberships,
  }),
});

export const users: readonly AudienceUser[] = [
  {
    id: IDS.admin,
    name: "admin",
    tenant: IDS.orgA,
    memberships: [
      { scope: "organization", id: IDS.orgA, roles: ["admin"], via: "staff" },
    ],
  },
  {
    id: IDS.integrationManager,
    name: "integrationManager",
    tenant: IDS.orgA,
    memberships: [
      {
        scope: "organization",
        id: IDS.orgA,
        roles: ["integrationManager"],
        via: "staff",
      },
    ],
  },
  {
    id: IDS.chatReader,
    name: "chatReader",
    tenant: IDS.orgA,
    memberships: [
      {
        scope: "organization",
        id: IDS.orgA,
        roles: ["chatReader"],
        via: "staff",
      },
    ],
  },
  {
    id: IDS.listed,
    name: "listed",
    tenant: IDS.orgA,
    memberships: [
      {
        scope: "organization",
        id: IDS.orgA,
        roles: ["staffMember"],
        via: "staff",
      },
    ],
  },
  {
    id: IDS.nestedTeam,
    name: "nestedTeam",
    tenant: IDS.orgA,
    memberships: [
      {
        scope: "organization",
        id: IDS.orgA,
        roles: ["staffMember"],
        via: "staff",
      },
    ],
  },
  {
    id: IDS.participant,
    name: "participant",
    tenant: IDS.orgA,
    memberships: [
      {
        scope: "organization",
        id: IDS.orgA,
        roles: ["staffMember"],
        via: "staff",
      },
    ],
  },
  {
    id: IDS.teamParticipant,
    name: "teamParticipant",
    tenant: IDS.orgA,
    memberships: [
      {
        scope: "organization",
        id: IDS.orgA,
        roles: ["staffMember"],
        via: "staff",
      },
    ],
  },
  { id: IDS.revokedStaff, name: "revokedStaff", memberships: [] },
  {
    id: IDS.impersonator,
    name: "impersonator",
    tenant: IDS.orgA,
    memberships: [
      {
        scope: "organization",
        id: IDS.orgA,
        roles: ["staffMember"],
        via: "staff",
      },
    ],
  },
  {
    id: IDS.contactA,
    name: "contactA",
    memberships: [
      {
        scope: "customer",
        id: IDS.custA,
        within: { organization: IDS.orgA },
        roles: ["contact"],
        via: "contact",
      },
    ],
  },
  { id: IDS.revokedContact, name: "revokedContact", memberships: [] },
  {
    id: IDS.mixed,
    name: "mixed",
    tenant: IDS.orgA,
    memberships: [
      {
        scope: "organization",
        id: IDS.orgA,
        roles: ["chatReader"],
        via: "staff",
      },
      {
        scope: "customer",
        id: IDS.custB,
        within: { organization: IDS.orgB },
        roles: ["contact"],
        via: "contact",
      },
    ],
  },
];

export const teams = [
  { id: TEAMS.parent },
  { id: TEAMS.child },
  { id: TEAMS.other },
];

export const connections = [
  {
    id: IDS.connOrg,
    organization_id: IDS.orgA,
    audience: "organization" as const,
    blocked: false,
    user_ids: [IDS.listed],
    team_ids: [TEAMS.parent],
  },
  {
    id: IDS.connMembers,
    organization_id: IDS.orgA,
    audience: "members" as const,
    blocked: false,
    // Duplicates and a null element exercise Postgres array matching and deduplication.
    user_ids: [null, IDS.listed, IDS.listed, IDS.revokedStaff],
    team_ids: [null, TEAMS.parent, TEAMS.parent],
  },
  {
    id: IDS.connParticipants,
    organization_id: IDS.orgA,
    audience: "participants" as const,
    blocked: false,
    // Stale audience entries after switching mode to participants.
    user_ids: [IDS.listed, IDS.chatReader],
    team_ids: [TEAMS.parent],
  },
  {
    id: IDS.connBlocked,
    organization_id: IDS.orgA,
    audience: "members" as const,
    blocked: true,
    user_ids: [IDS.listed],
    team_ids: [TEAMS.parent],
  },
  {
    id: IDS.connNullArrays,
    organization_id: IDS.orgA,
    audience: "members" as const,
    blocked: false,
    user_ids: null,
    team_ids: [],
  },
  {
    id: IDS.connOrgB,
    organization_id: IDS.orgB,
    audience: "members" as const,
    blocked: false,
    user_ids: [IDS.mixed],
    team_ids: [],
  },
];

export const chatThreads = [
  { id: IDS.ctOrg, organization_id: IDS.orgA },
  { id: IDS.ctMembers, organization_id: IDS.orgA },
  { id: IDS.ctPrivate, organization_id: IDS.orgA },
  { id: IDS.ctRestricted, organization_id: IDS.orgA },
  { id: IDS.ctBlockedConn, organization_id: IDS.orgA },
  { id: IDS.ctBlockedThread, organization_id: IDS.orgA },
  { id: IDS.ctNullParent, organization_id: IDS.orgA },
  { id: IDS.ctNullArrays, organization_id: IDS.orgA },
  { id: IDS.ctCustomerA, organization_id: IDS.orgA },
  { id: IDS.ctCustomerB, organization_id: IDS.orgB },
];

export const threads = [
  {
    id: IDS.thOrg,
    organization_id: IDS.orgA,
    connection_id: IDS.connOrg,
    chat_thread_id: IDS.ctOrg,
    restricted: false,
    blocked: false,
  },
  {
    id: IDS.thMembers,
    organization_id: IDS.orgA,
    connection_id: IDS.connMembers,
    chat_thread_id: IDS.ctMembers,
    restricted: false,
    blocked: false,
  },
  {
    id: IDS.thPrivate,
    organization_id: IDS.orgA,
    connection_id: IDS.connParticipants,
    chat_thread_id: IDS.ctPrivate,
    restricted: false,
    blocked: false,
  },
  {
    id: IDS.thRestricted,
    organization_id: IDS.orgA,
    connection_id: IDS.connMembers,
    chat_thread_id: IDS.ctRestricted,
    restricted: true,
    blocked: false,
  },
  {
    id: IDS.thBlockedConn,
    organization_id: IDS.orgA,
    connection_id: IDS.connBlocked,
    chat_thread_id: IDS.ctBlockedConn,
    restricted: false,
    blocked: false,
  },
  {
    id: IDS.thBlockedThread,
    organization_id: IDS.orgA,
    connection_id: IDS.connMembers,
    chat_thread_id: IDS.ctBlockedThread,
    restricted: false,
    blocked: true,
  },
  {
    id: IDS.thNullParent,
    organization_id: IDS.orgA,
    connection_id: null,
    chat_thread_id: IDS.ctNullParent,
    restricted: false,
    blocked: false,
  },
  {
    id: IDS.thNullArrays,
    organization_id: IDS.orgA,
    connection_id: IDS.connNullArrays,
    chat_thread_id: IDS.ctNullArrays,
    restricted: false,
    blocked: false,
  },
  {
    id: IDS.thCustomerA,
    organization_id: IDS.orgA,
    connection_id: IDS.connParticipants,
    chat_thread_id: IDS.ctCustomerA,
    restricted: false,
    blocked: false,
  },
  {
    id: IDS.thCustomerB,
    organization_id: IDS.orgB,
    connection_id: IDS.connOrgB,
    chat_thread_id: IDS.ctCustomerB,
    restricted: false,
    blocked: false,
  },
];

export const messages = [
  { id: IDS.msgOrg, organization_id: IDS.orgA, thread_id: IDS.thOrg },
  { id: IDS.msgMembers, organization_id: IDS.orgA, thread_id: IDS.thMembers },
  { id: IDS.msgPrivate, organization_id: IDS.orgA, thread_id: IDS.thPrivate },
  {
    id: IDS.msgRestricted,
    organization_id: IDS.orgA,
    thread_id: IDS.thRestricted,
  },
  {
    id: IDS.msgBlockedConn,
    organization_id: IDS.orgA,
    thread_id: IDS.thBlockedConn,
  },
  {
    id: IDS.msgBlockedThread,
    organization_id: IDS.orgA,
    thread_id: IDS.thBlockedThread,
  },
  {
    id: IDS.msgNullParent,
    organization_id: IDS.orgA,
    thread_id: IDS.thNullParent,
  },
  {
    id: IDS.msgNullArrays,
    organization_id: IDS.orgA,
    thread_id: IDS.thNullArrays,
  },
  {
    id: IDS.msgCustomerA,
    organization_id: IDS.orgA,
    thread_id: IDS.thCustomerA,
  },
  {
    id: IDS.msgCustomerB,
    organization_id: IDS.orgB,
    thread_id: IDS.thCustomerB,
  },
];

export const tables = {
  team_members: [
    { team_id: TEAMS.parent, user_id: null, member_team_id: TEAMS.child },
    { team_id: TEAMS.child, user_id: IDS.nestedTeam, member_team_id: null },
    {
      team_id: TEAMS.other,
      user_id: IDS.teamParticipant,
      member_team_id: null,
    },
  ],
  connection_members: [
    { connection_id: IDS.connOrg, user_id: IDS.listed, team_id: null },
    { connection_id: IDS.connOrg, user_id: null, team_id: TEAMS.parent },
    { connection_id: IDS.connMembers, user_id: IDS.listed, team_id: null },
    {
      connection_id: IDS.connMembers,
      user_id: IDS.revokedStaff,
      team_id: null,
    },
    { connection_id: IDS.connMembers, user_id: null, team_id: TEAMS.parent },
    // Stale rows after changing mode to participants.
    { connection_id: IDS.connParticipants, user_id: IDS.listed, team_id: null },
    {
      connection_id: IDS.connParticipants,
      user_id: IDS.chatReader,
      team_id: null,
    },
    {
      connection_id: IDS.connParticipants,
      user_id: null,
      team_id: TEAMS.parent,
    },
    { connection_id: IDS.connBlocked, user_id: IDS.listed, team_id: null },
    { connection_id: IDS.connBlocked, user_id: null, team_id: TEAMS.parent },
    { connection_id: IDS.connOrgB, user_id: IDS.mixed, team_id: null },
  ],
  chat_thread_participants: [
    {
      thread_id: IDS.ctPrivate,
      organization_id: IDS.orgA,
      kind: "user",
      user_id: IDS.participant,
      team_id: null,
      customer_id: null,
    },
    {
      thread_id: IDS.ctPrivate,
      organization_id: IDS.orgA,
      kind: "team",
      user_id: null,
      team_id: TEAMS.other,
      customer_id: null,
    },
    {
      thread_id: IDS.ctRestricted,
      organization_id: IDS.orgA,
      kind: "user",
      user_id: IDS.participant,
      team_id: null,
      customer_id: null,
    },
    {
      thread_id: IDS.ctCustomerA,
      organization_id: IDS.orgA,
      kind: "customer",
      // Stray user_id on a customer row must not admit admin as staff.
      user_id: IDS.admin,
      team_id: null,
      customer_id: IDS.custA,
    },
    {
      thread_id: IDS.ctCustomerA,
      organization_id: IDS.orgA,
      kind: "customer",
      user_id: null,
      team_id: null,
      // Equal to a staff user's id: customer_id is a scope id, never a user id.
      customer_id: IDS.impersonator,
    },
    {
      thread_id: IDS.ctCustomerB,
      organization_id: IDS.orgB,
      kind: "customer",
      user_id: null,
      team_id: null,
      customer_id: IDS.custB,
    },
  ],
};

export const relations = memoryRelationSource(permissions, {
  rows: {
    team: teams,
    connection: connections,
    chatThread: chatThreads,
    thread: threads,
    arrayThread: threads,
    message: messages,
    arrayMessage: messages,
  },
  tables,
});

function sqlUuid(value: string | null): string {
  return value === null ? "null::uuid" : `'${value}'::uuid`;
}

function sqlUuidArray(values: readonly (string | null)[] | null): string {
  if (values === null) {
    return "null::uuid[]";
  }
  if (values.length === 0) {
    return "'{}'::uuid[]";
  }
  return `array[${values.map(sqlUuid).join(", ")}]::uuid[]`;
}

function sqlBigintArray(values: readonly (number | null)[] | null): string {
  if (values === null) {
    return "null::bigint[]";
  }
  if (values.length === 0) {
    return "'{}'::bigint[]";
  }
  return `array[${values.map((v) => (v === null ? "null::bigint" : `${String(v)}::bigint`)).join(", ")}]::bigint[]`;
}

const orgMemberRows = users.flatMap((user) =>
  user.memberships
    .filter((m) => m.scope === "organization" && m.id !== undefined)
    .flatMap((m) =>
      m.roles.map(
        (r) =>
          `  ('${m.id}'::uuid, '${user.id}'::uuid, '${r}', '${m.via ?? "staff"}')`,
      ),
    ),
);

const customerContactRows = users.flatMap((user) =>
  user.memberships
    .filter((m) => m.scope === "customer" && m.id !== undefined)
    .flatMap((m) =>
      m.roles.map(
        (r) =>
          `  ('${m.within?.["organization"] ?? ""}'::uuid, '${m.id}'::uuid, '${user.id}'::uuid, '${r}', '${m.via ?? "contact"}')`,
      ),
    ),
);

export const setupSql = `
create role authenticated nologin;
create role anon nologin;
create role service_role nologin;
create role supabase_auth_admin nologin;
grant authenticated, anon, service_role to tester;
create schema auth;
create table auth.users (id uuid primary key);
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
create function auth.role() returns text language sql stable as $$
  select auth.jwt() ->> 'role'
$$;
grant usage on schema auth to authenticated, anon, service_role;
grant execute on all functions in schema auth to authenticated, anon, service_role;
grant usage on schema public to authenticated, anon, service_role;

insert into auth.users (id) values
${users.map((u) => `  ('${u.id}'::uuid)`).join(",\n")};

create table public.organization_members (
  organization_id uuid not null,
  user_id uuid not null references auth.users on delete cascade,
  role text not null,
  via text not null default 'staff'
);
insert into public.organization_members (organization_id, user_id, role, via) values
${orgMemberRows.join(",\n")};

create table public.customer_contacts (
  organization_id uuid not null,
  customer_id uuid not null,
  user_id uuid not null references auth.users on delete cascade,
  role text not null,
  via text not null default 'contact'
);
insert into public.customer_contacts (organization_id, customer_id, user_id, role, via) values
${customerContactRows.join(",\n")};

create table public.team (
  id bigint primary key
);
insert into public.team (id) values ${teams.map((t) => `(${String(t.id)})`).join(", ")};

create table public.team_members (
  team_id bigint not null references public.team (id),
  user_id uuid references auth.users (id),
  member_team_id bigint references public.team (id),
  check ((user_id is null) <> (member_team_id is null))
);
insert into public.team_members (team_id, user_id, member_team_id) values
${tables.team_members.map((r) => `  (${String(r.team_id)}, ${sqlUuid(r.user_id)}, ${r.member_team_id === null ? "null" : String(r.member_team_id)})`).join(",\n")};

create table public.connection (
  id uuid primary key,
  organization_id uuid not null,
  audience text not null check (audience in ('organization', 'members', 'participants')),
  blocked boolean not null default false,
  user_ids uuid[],
  team_ids bigint[],
  unique (organization_id, id)
);
insert into public.connection (id, organization_id, audience, blocked, user_ids, team_ids) values
${connections.map((c) => `  ('${c.id}'::uuid, '${c.organization_id}'::uuid, '${c.audience}', ${String(c.blocked)}, ${sqlUuidArray(c.user_ids)}, ${sqlBigintArray(c.team_ids)})`).join(",\n")};

create table public.connection_members (
  connection_id uuid not null references public.connection (id),
  user_id uuid references auth.users (id),
  team_id bigint references public.team (id),
  check ((user_id is null) <> (team_id is null))
);
insert into public.connection_members (connection_id, user_id, team_id) values
${tables.connection_members.map((r) => `  ('${r.connection_id}'::uuid, ${sqlUuid(r.user_id)}, ${r.team_id === null ? "null" : String(r.team_id)})`).join(",\n")};

create table public.chat_thread (
  id uuid primary key,
  organization_id uuid not null,
  unique (organization_id, id)
);
insert into public.chat_thread (id, organization_id) values
${chatThreads.map((ct) => `  ('${ct.id}'::uuid, '${ct.organization_id}'::uuid)`).join(",\n")};

create table public.chat_thread_participants (
  thread_id uuid not null,
  organization_id uuid not null,
  kind text not null check (kind in ('user', 'team', 'customer')),
  user_id uuid references auth.users (id),
  team_id bigint references public.team (id),
  customer_id uuid,
  foreign key (organization_id, thread_id) references public.chat_thread (organization_id, id)
);
insert into public.chat_thread_participants (thread_id, organization_id, kind, user_id, team_id, customer_id) values
${tables.chat_thread_participants.map((r) => `  ('${r.thread_id}'::uuid, '${r.organization_id}'::uuid, '${r.kind}', ${sqlUuid(r.user_id)}, ${r.team_id === null ? "null" : String(r.team_id)}, ${sqlUuid(r.customer_id)})`).join(",\n")};

create table public.thread (
  id uuid primary key,
  organization_id uuid not null,
  connection_id uuid,
  chat_thread_id uuid not null,
  restricted boolean not null default false,
  blocked boolean not null default false,
  unique (organization_id, id),
  foreign key (organization_id, connection_id) references public.connection (organization_id, id),
  foreign key (organization_id, chat_thread_id) references public.chat_thread (organization_id, id)
);
insert into public.thread (id, organization_id, connection_id, chat_thread_id, restricted, blocked) values
${threads.map((t) => `  ('${t.id}'::uuid, '${t.organization_id}'::uuid, ${sqlUuid(t.connection_id)}, '${t.chat_thread_id}'::uuid, ${String(t.restricted)}, ${String(t.blocked)})`).join(",\n")};

create table public.array_thread (
  id uuid primary key,
  organization_id uuid not null,
  connection_id uuid,
  chat_thread_id uuid not null,
  restricted boolean not null default false,
  blocked boolean not null default false,
  unique (organization_id, id),
  foreign key (organization_id, connection_id) references public.connection (organization_id, id),
  foreign key (organization_id, chat_thread_id) references public.chat_thread (organization_id, id)
);
insert into public.array_thread (id, organization_id, connection_id, chat_thread_id, restricted, blocked) values
${threads.map((t) => `  ('${t.id}'::uuid, '${t.organization_id}'::uuid, ${sqlUuid(t.connection_id)}, '${t.chat_thread_id}'::uuid, ${String(t.restricted)}, ${String(t.blocked)})`).join(",\n")};

create table public.message (
  id uuid primary key,
  organization_id uuid not null,
  thread_id uuid not null,
  foreign key (organization_id, thread_id) references public.thread (organization_id, id)
);
insert into public.message (id, organization_id, thread_id) values
${messages.map((m) => `  ('${m.id}'::uuid, '${m.organization_id}'::uuid, '${m.thread_id}'::uuid)`).join(",\n")};

create table public.array_message (
  id uuid primary key,
  organization_id uuid not null,
  thread_id uuid not null,
  foreign key (organization_id, thread_id) references public.array_thread (organization_id, id)
);
insert into public.array_message (id, organization_id, thread_id) values
${messages.map((m) => `  ('${m.id}'::uuid, '${m.organization_id}'::uuid, '${m.thread_id}'::uuid)`).join(",\n")};

create table public.workspace (id uuid primary key, organization_id uuid not null);
create table public.chat (id uuid primary key, organization_id uuid not null);

grant select on public.connection, public.chat_thread, public.thread, public.array_thread, public.message, public.array_message, public.team to authenticated;
`;
