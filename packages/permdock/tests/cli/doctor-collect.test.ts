import { existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import type {
  DoctorFiles,
  DoctorFinding,
} from "../../src/cli/shared/doctor-types.ts";
import type { PermDockConfig } from "../../src/cli/types.ts";

import { runCollect } from "../../src/cli/collect.ts";
import { pd002, pd003, pd004 } from "../../src/cli/doctor/catalog.ts";
import { pd018, pd023, pd025, pd029 } from "../../src/cli/doctor/fixtures.ts";
import { pd044 } from "../../src/cli/doctor/next.ts";
import {
  pd017,
  pd019,
  pd021,
  pd024,
  pd026,
  pd033,
  pd035,
} from "../../src/cli/doctor/policy.ts";
import {
  pd016,
  pd020,
  pd027,
  pd030,
  pd031,
  pd032,
  pd034,
  pd037,
} from "../../src/cli/doctor/rls.ts";
import {
  NOW,
  PERMISSIONS,
  policyProject,
  project,
  quietIo,
  removeProjects,
} from "./doctor-kit.ts";

describe("doctor collect", () => {
  afterAll(removeProjects);

  type Check = (input: {
    readonly cwd: string;
    readonly config: PermDockConfig;
  }) => Promise<readonly DoctorFinding[]> | readonly DoctorFinding[];

  const withRuntime =
    (
      check: (input: {
        readonly cwd: string;
        readonly config: PermDockConfig;
        readonly now: Date;
        readonly io: typeof quietIo;
        readonly env: Readonly<Record<string, string | undefined>>;
      }) => Promise<readonly DoctorFinding[]>,
    ): Check =>
    (input) =>
      check({ ...input, now: NOW, io: quietIo, env: {} });

  const POLICY_CHECKS: Readonly<Record<string, Check>> = {
    PD003: withRuntime(pd003),
    PD016: pd016,
    PD017: pd017,
    PD018: pd018,
    PD019: pd019,
    PD020: pd020,
    PD021: withRuntime(pd021),
    PD023: pd023,
    PD024: pd024,
    PD025: pd025,
    PD026: pd026,
    PD027: pd027,
    PD029: pd029,
    PD030: pd030,
    PD031: pd031,
    PD032: pd032,
    PD033: pd033,
    PD034: pd034,
    PD035: pd035,
    PD037: pd037,
    PD044: withRuntime(pd044),
  };

  function messages(findings: readonly DoctorFinding[]): readonly string[] {
    return findings.map((item) => item.message);
  }

  describe("doctor checks that read the policy", () => {
    const cwd = project({
      "src/permissions.ts": PERMISSIONS,
      "src/not-policy.ts": "export const policy = { nope: true };\n",
      "memberships.json": JSON.stringify({ memberships: [] }),
      "credentials.json": JSON.stringify({ credentials: [] }),
      "supabase/config.toml": "[auth]\njwt_expiry = 7200\n",
    });
    const reach = {
      rls: { authorize: "jwt" },
      doctor: {
        memberships: "./memberships.json",
        credentials: "./credentials.json",
      },
    } as const;

    it.each(Object.entries(POLICY_CHECKS))(
      "%s reports nothing without a policy or with one that does not load",
      async (_code, check) => {
        expect(await check({ cwd, config: {} })).toStrictEqual([]);
        expect(
          await check({
            cwd,
            config: { ...reach, policy: "./src/missing.ts" },
          }),
        ).toStrictEqual([]);
        expect(
          await check({
            cwd,
            config: { ...reach, policy: "./src/not-policy.ts" },
          }),
        ).toStrictEqual([]);
      },
    );
  });

  describe("PD002, PD003 and PD004 read the collected catalog", () => {
    it("PD002 names an unknown permission and is silent without a permissions module", async () => {
      const cwd = policyProject(
        {},
        {
          "src/check.ts": `import { permissions } from './permissions.ts';\nexport const x = can(permissions.post.nope);\n`,
        },
      );
      expect(
        messages(await pd002({ cwd, config: {}, now: NOW, io: quietIo })),
      ).toStrictEqual(["unknown permission can:post.nope at src/check.ts:2"]);
      expect(
        await pd002({
          cwd,
          config: { permissions: "./src/missing.ts" },
          now: NOW,
          io: quietIo,
        }),
      ).toStrictEqual([]);
    });

    it("PD002 reads the sources without writing a catalog", async () => {
      const cwd = policyProject(
        {},
        {
          "src/check.ts": `import { permissions } from './permissions.ts';\nexport const x = can(permissions.post.read);\n`,
        },
      );
      const catalog = join(cwd, "permissions.catalog.json");
      rmSync(catalog, { force: true });
      expect(
        await pd002({ cwd, config: {}, now: NOW, io: quietIo }),
      ).toStrictEqual([]);
      expect(existsSync(catalog)).toBe(false);
    });

    it("PD003 names a used permission no grant gives", async () => {
      const cwd = policyProject(
        {
          policy: `  roles: [role('member', [allow(permissions.post.read)])],`,
        },
        {
          "src/check.ts": `import { permissions } from './permissions.ts';\nexport const a = can(permissions.post.read);\nexport const b = can(permissions.post.update);\n`,
        },
      );
      const findings = await pd003({
        cwd,
        config: { policy: "./src/policy.ts" },
        now: NOW,
        io: quietIo,
      });
      expect(findings).toStrictEqual([
        {
          code: "PD003",
          severity: "warning",
          message:
            "post.update is used but never granted (src/check.ts:3 (can))",
          fix: "add an allow() with a to: selector, or a role() binding, in definePolicy",
        },
      ]);
    });

    it("PD004 is silent on a fresh catalog and without a permissions module", async () => {
      const cwd = policyProject({});
      expect(
        await pd004({ cwd, config: {}, now: NOW, io: quietIo }),
      ).toHaveLength(1);
      expect(
        await pd004({
          cwd,
          config: { permissions: "./src/missing.ts" },
          now: NOW,
          io: quietIo,
        }),
      ).toStrictEqual([]);
      await runCollect({
        cwd,
        config: {},
        collect: {},
        check: false,
        now: NOW,
        io: quietIo,
      });
      expect(
        await pd004({ cwd, config: {}, now: NOW, io: quietIo }),
      ).toStrictEqual([]);
    });
  });

  describe("PD016 and PD027 under an rls config", () => {
    it("PD016 reads opaque checks and accepts sqlFunction fixtures", async () => {
      const cwd = policyProject(
        {
          policy: `  roles: [role('member', [
    allow(permissions.post.update, { check: opaque({ sql: 'ok(id)', fingerprint: 'x' }) }),
    allow(permissions.post.read, { check: sqlFunction('job_permitted', { args: [{ field: 'id' }], twin: { authorId: principal.id } }) }),
  ])],`,
        },
        { "fixtures/rls.json": "{}" },
      );
      const config = {
        policy: "./src/policy.ts",
        rls: { fixtures: "./fixtures/rls.json" },
      };
      expect(messages(await pd016({ cwd, config }))).toStrictEqual([
        "policy has opaque RLS conditions that deny in memory",
      ]);
      expect(
        messages(await pd016({ cwd, config: { ...config, rls: {} } })),
      ).toStrictEqual([
        "policy has opaque RLS conditions that deny in memory",
        "sqlFunction grants have no rls fixtures for verify --db-url-stdin",
      ]);
    });

    it("PD027 names a policy-level grant without a role", async () => {
      const cwd = policyProject({
        policy: `  grants: [allow(permissions.post.read, { to: authenticated(), check: { orgId: context.org } })],`,
      });
      expect(
        messages(
          await pd027({ cwd, config: { policy: "./src/policy.ts", rls: {} } }),
        ),
      ).toStrictEqual([
        expect.stringMatching(/^post\.read reads context\.org: /u),
      ]);
    });
  });

  describe("PD017 sensitive verbs", () => {
    it("skips denies, other verbs, approvals, denied leaves and repeats", async () => {
      const cwd = policyProject({
        policy: `  roles: [
    role('a', [
      allow(permissions.post.approve),
      allow(permissions.post.read),
      allow(permissions.post.pay, { approval: 'human' }),
      allow(permissions.post.transfer),
      deny(permissions.post.transfer),
    ]),
    role('b', [allow(permissions.post.approve)]),
  ],`,
      });
      const config = { policy: "./src/policy.ts" };
      expect(messages(await pd017({ cwd, config }))).toStrictEqual([
        "post.approve is a sensitive verb without approval",
      ]);
      expect(
        messages(
          await pd017({
            cwd,
            config: { ...config, doctor: { sensitiveActions: ["read"] } },
          }),
        ),
      ).toStrictEqual(["post.read is a sensitive verb without approval"]);
    });

    it("matches a camelCase prefix and ignores a deny of another role", async () => {
      const cwd = policyProject(
        {
          policy: `  roles: [
    role('a', [allow(permissions.post.deleteAll)]),
    role('b', [deny(permissions.post.deleteAll)]),
  ],`,
        },
        {
          "src/permissions.ts": `import { definePermissions, resource } from 'permdock';
export const permissions = definePermissions({
  post: resource({ actions: ['read', 'delete', 'deleteAll'] }),
});
`,
        },
      );
      expect(
        messages(
          await pd017({
            cwd,
            config: {
              policy: "./src/policy.ts",
              doctor: { sensitiveActions: ["delete"] },
            },
          }),
        ),
      ).toStrictEqual(["post.deleteAll is a sensitive verb without approval"]);
    });
  });

  describe("PD024 self-approval", () => {
    it("names a policy-level grant without a role", async () => {
      const cwd = policyProject({
        policy: `  grants: [allow(permissions.post.pay, { to: authenticated(), approval: { mode: "confirm" } })],`,
      });
      expect(
        messages(await pd024({ cwd, config: { policy: "./src/policy.ts" } })),
      ).toStrictEqual([
        "post.pay sets approval.mode: 'confirm', so the requester can approve their own request",
      ]);
    });
  });

  describe("PD018 separation of duties", () => {
    const policy = `  roles: [
    role('preparer', [allow(permissions.post.read)], { exclusiveWith: ['approver'] }),
    role('approver', [allow(permissions.post.approve)]),
  ],`;

    it("warns on a missing or unparsable fixture", async () => {
      const cwd = policyProject(
        { policy },
        { "bad.json": "{", "num.json": "5" },
      );
      const run = async (memberships: string) =>
        messages(
          await pd018({
            cwd,
            config: { policy: "./src/policy.ts", doctor: { memberships } },
          }),
        );
      expect(await run("./absent.json")).toStrictEqual([
        "doctor.memberships fixture ./absent.json is missing",
      ]);
      expect(await run("./bad.json")).toStrictEqual([
        "doctor.memberships fixture ./bad.json is not valid JSON",
      ]);
      expect(await run("./num.json")).toStrictEqual([]);
    });

    it("names a membership without a principal as unknown and reads a custom role without includes", async () => {
      const cwd = policyProject(
        { policy },
        {
          "memberships.json": JSON.stringify({
            customRoles: [{ tenant: "o1", name: "empty" }],
            memberships: [{ roles: ["preparer", "approver"] }],
          }),
        },
      );
      expect(
        messages(
          await pd018({
            cwd,
            config: {
              policy: "./src/policy.ts",
              doctor: { memberships: "./memberships.json" },
            },
          }),
        ),
      ).toStrictEqual([
        "membership unknown holds exclusive roles approver and preparer",
      ]);
    });
  });

  describe("PD020 and PD021 hostable permissions", () => {
    it("PD020 only names hostable permissions on tables rls compiles", async () => {
      const cwd = policyProject({
        policy: `  roles: [role('member', [allow(permissions.post.read)])],
  hostable: [permissions.post.read],`,
        plain: `  roles: [role('member', [allow(permissions.post.read)])],`,
      });
      const config = (tables: Readonly<Record<string, string>>) => ({
        policy: "./src/policy.ts",
        rls: { tables },
      });
      expect(
        await pd020({ cwd, config: config({ note: "notes" }) }),
      ).toStrictEqual([]);
      expect(
        messages(await pd020({ cwd, config: config({ post: "posts" }) })),
      ).toStrictEqual([
        "hostable permissions are also compiled into RLS, which never sees hosted grants: post.read",
      ]);
      expect(
        await pd020({ cwd, config: { policy: "./src/plain.ts", rls: {} } }),
      ).toStrictEqual([]);
      expect(
        await pd021({ cwd, config: { policy: "./src/plain.ts" }, env: {} }),
      ).toStrictEqual([]);
    });
  });

  describe("PD019 JWT roles outliving a revocation", () => {
    const policy = `  roles: [role('clerk', [allow(permissions.post.approve)])],`;

    it("reads [auth] jwt_expiry, the default sensitive verbs and rls.authorize", async () => {
      const config = {
        policy: "./src/policy.ts",
        rls: { authorize: "jwt" },
      } as const;
      const long = policyProject(
        {
          policy,
          quiet: `  roles: [role('reader', [allow(permissions.post.read)])],`,
        },
        {
          "supabase/config.toml":
            '[api]\njwt_expiry = 9000\n\n[auth]\nsite_url = "x"\njwt_expiry = 7200\n',
        },
      );
      expect(messages(await pd019({ cwd: long, config }))).toStrictEqual([
        "the RLS helpers and authorize() read roles from the JWT and jwt_expiry is 7200s: a revoked role keeps post.approve until the token expires",
      ]);
      expect(
        await pd019({
          cwd: long,
          config: { ...config, policy: "./src/quiet.ts" },
        }),
      ).toStrictEqual([]);
      expect(
        await pd019({ cwd: long, config: { policy: "./src/policy.ts" } }),
      ).toStrictEqual([]);

      const noFile = policyProject({ policy });
      expect(await pd019({ cwd: noFile, config })).toStrictEqual([]);
      const otherSection = policyProject(
        { policy },
        { "supabase/config.toml": "[api]\njwt_expiry = 9000\n" },
      );
      expect(await pd019({ cwd: otherSection, config })).toStrictEqual([]);
    });
  });

  describe("PD023 custom roles", () => {
    const policy = `  scopes: { tenant: { key: 'orgId' } },
  roles: [role('viewer', [allow(permissions.post.read)], { on: 'tenant' })],`;

    it("drops a grant that carries a condition", async () => {
      const cwd = policyProject(
        { policy },
        {
          "memberships.json": JSON.stringify({
            customRoles: [
              {
                tenant: "o1",
                name: "narrow",
                grants: [{ permission: "post.read", where: { orgId: "o1" } }],
              },
            ],
          }),
          "empty.json": "{}",
          "bad.json": "{",
        },
      );
      const run = async (memberships: string) =>
        pd023({
          cwd,
          config: { policy: "./src/policy.ts", doctor: { memberships } },
        });
      expect(await run("./memberships.json")).toStrictEqual([
        {
          code: "PD023",
          severity: "warning",
          message:
            "custom role narrow in o1 drops permission post.read (condition-not-allowed)",
          fix: "remove the condition; custom-role grants inherit the declared grant condition",
        },
      ]);
      expect(await run("./empty.json")).toStrictEqual([]);
      expect(await run("./bad.json")).toStrictEqual([]);
      expect(await run("./absent.json")).toStrictEqual([]);
    });

    it("caps a global custom role by the assignable global roles", async () => {
      const cwd = policyProject(
        {
          policy: `  roles: [role('support', [allow(permissions.post.read)], { assignable: true }), role('root', [allow(permissions.post.approve)])],`,
        },
        {
          "memberships.json": JSON.stringify({
            customRoles: [
              {
                scope: "global",
                name: "ops",
                grants: [
                  { permission: "post.read" },
                  { permission: "post.approve" },
                ],
              },
            ],
          }),
        },
      );
      expect(
        await pd023({
          cwd,
          config: {
            policy: "./src/policy.ts",
            doctor: { memberships: "./memberships.json" },
          },
        }),
      ).toStrictEqual([
        {
          code: "PD023",
          severity: "warning",
          message:
            "global custom role ops drops permission post.approve (outside-ceiling)",
          fix: "grant it to a declared assignable role, or remove it from the custom role",
        },
      ]);
    });
  });

  describe("PD029 credential fixtures", () => {
    it("ignores fixtures that are missing, unparsable or not objects", () => {
      const cwd = project({
        "bad.json": "{",
        "text.json": '"text"',
        "shapes.json": JSON.stringify({
          credentials: "none",
          settings: { acme: null, globex: { credentials: { maxTtl: 60 } } },
        }),
        "flat.json": JSON.stringify({ settings: "all" }),
      });
      for (const credentials of [
        "./absent.json",
        "./bad.json",
        "./text.json",
        "./shapes.json",
        "./flat.json",
      ]) {
        expect({
          credentials,
          findings: pd029({ cwd, config: { doctor: { credentials } } }),
        }).toStrictEqual({ credentials, findings: [] });
      }
    });

    it("reads the fixture through the files reader it is given", () => {
      const disk: Readonly<Record<string, string>> = {
        "/virtual/credentials.json": JSON.stringify({
          credentials: [{ id: "k1" }],
          settings: { acme: { credentials: { allowNoExpiry: true } } },
        }),
      };
      const files: DoctorFiles = {
        exists: (file) => Object.hasOwn(disk, file),
        read: (file) => disk[file] ?? "",
        list: () => [],
        isDirectory: () => false,
      };
      expect(
        messages(
          pd029({
            cwd: "/virtual",
            config: { doctor: { credentials: "./credentials.json" } },
            files,
          }),
        ),
      ).toStrictEqual([
        "credentials[0] is not a valid v1 credential, so it verifies to no subject",
        "tenant acme allows API keys that never expire",
      ]);
    });
  });

  describe("PD025 scoped memberships", () => {
    const policy = `  scopes: { tenant: { key: 'orgId' }, team: { key: 'teamId', within: 'tenant' } },
  roles: [role('viewer', [allow(permissions.post.read)], { on: 'tenant' })],`;

    it("names a membership without a principal by its index", async () => {
      const cwd = policyProject(
        { policy },
        {
          "memberships.json": JSON.stringify({
            memberships: [
              { scope: "tenant", id: "o1", roles: ["viewer"] },
              { scope: "team", id: "t1", roles: ["viewer"] },
            ],
          }),
          "empty.json": "{}",
          "bad.json": "{",
        },
      );
      const run = async (memberships: string) =>
        messages(
          await pd025({
            cwd,
            config: { policy: "./src/policy.ts", doctor: { memberships } },
          }),
        );
      expect(await run("./memberships.json")).toStrictEqual([
        expect.stringMatching(
          /^membership 1 grants nothing: its scope is not one of tenant, team/u,
        ),
      ]);
      expect(await run("./empty.json")).toStrictEqual([]);
      expect(await run("./bad.json")).toStrictEqual([]);
      expect(await run("./absent.json")).toStrictEqual([]);
    });
  });

  describe("PD030 field-limited reads", () => {
    const policy = `  roles: [role('member', [
    allow(permissions.post.read, { fields: ['id', 'title'] }),
    allow(permissions.post.list, { fields: ['id', 'authorId', 'orgId', 'title', 'secret'] }),
    allow(permissions.post.update, { fields: ['title'] }),
    allow(permissions.note.read, { fields: ['title'] }),
    deny(permissions.note.read, { fields: ['secret'] }),
  ])],`;

    it("names row-level tables, then views without revoked columns", async () => {
      const cwd = policyProject({
        policy,
        covered: `  roles: [role('member', [allow(permissions.post.list, { fields: ['id', 'authorId', 'orgId', 'title', 'secret'] })])],`,
      });
      const run = async (rls: NonNullable<PermDockConfig["rls"]>) =>
        messages(
          await pd030({ cwd, config: { policy: "./src/policy.ts", rls } }),
        );
      expect(await run({})).toStrictEqual([
        "read grants on note limit secret, but RLS on note is row-level: any client that reads note directly gets those columns",
        "read grants on post limit authorId, orgId, secret, but RLS on post is row-level: any client that reads post directly gets those columns",
      ]);
      expect(
        await run({ fields: "views", tables: { post: "posts" } }),
      ).toStrictEqual([
        "note_visible masks secret, but note still returns them to a direct read",
        "posts_visible masks authorId, orgId, secret, but posts still returns them to a direct read",
      ]);
      expect(await run({ fields: "views", revokeColumns: true })).toStrictEqual(
        [],
      );
      expect(
        await pd030({ cwd, config: { policy: "./src/covered.ts", rls: {} } }),
      ).toStrictEqual([]);
    });
  });

  const GRAPH = `import { allow, definePermissions, definePolicy, relation, resource } from 'permdock';

export const permissions = definePermissions({
  folder: resource({
    actions: ['read'],
    parent: { field: 'parentId', resource: 'folder' },
    relations: { lead: { edge: 'folder_leads' } },
  }),
  doc: resource({
    actions: ['read'],
    parent: { field: 'folderId', resource: 'folder' },
    restricted: 'restricted',
  }),
  Upper: resource({
    actions: ['read'],
    parent: { field: 'parentId', resource: 'Upper' },
    relations: { lead: { edge: 'upper_leads' } },
  }),
});

export const policy = definePolicy(permissions, {
  grants: [
    allow(permissions.folder.read, {
      to: relation(permissions.folder, 'lead', { through: 'parent' }),
    }),
    allow(permissions.Upper.read, {
      to: relation(permissions.Upper, 'lead', { through: 'parent' }),
    }),
  ],
  subject: () => null,
});
`;

  describe("PD031 and PD032 graph declarations", () => {
    it("accepts a walked self-parent and a restricted child its parent graph reaches", async () => {
      const cwd = project({ "src/graph.ts": GRAPH });
      expect(
        await pd031({ cwd, config: { policy: "./src/graph.ts" } }),
      ).toStrictEqual([]);
    });

    it("PD032 names a camelCase graph resource in snake_case and errors on a clash or a name SQL cannot hold", async () => {
      const cwd = project({ "src/graph.ts": GRAPH });
      expect(
        await pd032({ cwd, config: { policy: "./src/graph.ts", rls: {} } }),
      ).toStrictEqual([]);
      const clash = project({
        "src/graph.ts": `import { allow, definePermissions, definePolicy, relation, resource } from 'permdock';

export const permissions = definePermissions({
  chatThread: resource({ actions: ['read'], relations: { member: { edge: 'thread_members' } } }),
  chat_thread: resource({ actions: ['read'], relations: { member: { edge: 'old_members' } } }),
  odd: resource({ name: 'odd-name', actions: ['read'], relations: { member: { edge: 'odd_members' } } }),
});

export const policy = definePolicy(permissions, {
  grants: [
    allow(permissions.chatThread.read, { to: relation(permissions.chatThread, 'member') }),
    allow(permissions.chat_thread.read, { to: relation(permissions.chat_thread, 'member') }),
    allow(permissions.odd.read, { to: relation(permissions.odd, 'member') }),
  ],
  subject: () => null,
});
`,
      });
      expect(
        await pd032({
          cwd: clash,
          config: { policy: "./src/graph.ts", rls: {} },
        }),
      ).toStrictEqual([
        {
          code: "PD032",
          severity: "error",
          message:
            "graph resources chatThread and chat_thread both become permitted_chat_thread_ids in SQL, so the RLS generator refuses them",
          fix: "rename one of the resources",
        },
        {
          code: "PD032",
          severity: "error",
          message:
            "graph resource odd-name is not a SQL name, so the RLS generator cannot name its permitted_<name>_ids helper",
          fix: "rename the resource to letters, digits and underscores, starting with a letter",
        },
      ]);
    });
  });

  describe("PD033 role activation", () => {
    const policy = `  scopes: { tenant: { key: 'orgId' } },
  roles: [
    role('admin', [allow(permissions.post.update)], { on: 'tenant', activation: { maxDuration: 14_400 } }),
    role('member', [allow(permissions.post.read)], { on: 'tenant' }),
  ],`;

    it("warns when a fixture holds an activation role standing, never when it is eligible", async () => {
      const cwd = policyProject(
        { policy },
        {
          "standing.json": JSON.stringify({
            memberships: [
              { principal: "u1", tenant: "o1", roles: ["admin"] },
              { principal: "u2", tenant: "o1" },
            ],
          }),
          "eligible.json": JSON.stringify({
            memberships: [
              {
                principal: "u1",
                tenant: "o1",
                roles: ["member"],
                eligible: ["admin"],
              },
            ],
          }),
          "bad.json": "{",
        },
      );
      const run = async (memberships?: string) =>
        messages(
          await pd033({
            cwd,
            config: {
              policy: "./src/policy.ts",
              ...(memberships === undefined ? {} : { doctor: { memberships } }),
            },
          }),
        );
      expect(await run("./standing.json")).toStrictEqual([
        "activation role 'admin' is held standing by a fixture membership: an eligible-only role must never be held directly",
      ]);
      expect(await run("./eligible.json")).toStrictEqual([]);
      expect(await run("./bad.json")).toStrictEqual([]);
      expect(await run("./absent.json")).toStrictEqual([]);
      expect(await run()).toStrictEqual([]);
    });
  });

  describe("PD034, PD035 and PD037 stay quiet on a clean policy", () => {
    it("reports nothing without break-glass, with actorRequired and without migrations", async () => {
      const cwd = policyProject({
        policy: `  scopes: { tenant: { key: 'orgId' } },
  roles: [
    role('member', [allow(permissions.post.read, { where: { authorId: principal.id } })], { on: 'tenant' }),
    supportAccess({ role: 'support', actorRequired: true, consent: { by: 'owner', durations: [86_400] } }),
  ],`,
      });
      const config = { policy: "./src/policy.ts", rls: {} };
      expect(await pd034({ cwd, config })).toStrictEqual([]);
      expect(await pd035({ cwd, config })).toStrictEqual([]);
      expect(await pd037({ cwd, config })).toStrictEqual([]);
    });
  });
});
