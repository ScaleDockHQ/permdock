import { readFileSync } from "node:fs";
import { describe, expect, expectTypeOf, it } from "vitest";

import type { MembershipSource } from "../../src/core/interfaces.ts";
import type { PermDock } from "../../src/core/permdock.ts";
import type { Principal } from "../../src/core/subject.ts";
import type { VocabularyOf } from "../../src/core/type-helpers.ts";

import { definePermDock } from "../../src/better-supabase/index.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";
import { definePermDock as defineSupabase } from "../../src/supabase/index.ts";

const permissions = definePermissions({
  post: resource({ actions: ["read"] }),
});
const policy = definePolicy(permissions, {
  roles: [role("member", [allow(permissions.post.read)])],
  subject: (user: { id: string; roles: string[] } | null) => user,
});

type Vocabulary = VocabularyOf<typeof policy>;

const tenantPermissions = definePermissions({
  post: resource({
    actions: ["read"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});
const tenantPolicy = definePolicy(tenantPermissions, {
  scopes: { tenant: { key: "orgId" } },
  roles: [
    role("admin", [allow(tenantPermissions.post.read)], { on: "tenant" }),
    role("viewer", [allow(tenantPermissions.post.read)], { on: "tenant" }),
  ],
  subject: (user: Principal) => user,
});

const orgPermissions = definePermissions({
  project: resource({
    actions: ["update"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});
const orgPolicy = definePolicy(orgPermissions, {
  scopes: { organization: { key: "organization_id" } },
  roles: [
    role("member", [allow(orgPermissions.project.update)], {
      on: "organization",
    }),
  ],
  subject: (user: Principal) => user,
});

const orgA = "0d8c5a2e-3f4b-4c6d-8e9f-a1b2c3d4e5f6";
const orgB = "7e6d5c4b-3a29-4817-9605-f4e3d2c1b0a9";

/**
 * Claims in the shape the generated custom access token hook writes: Supabase
 * Auth's own claims, then `tenant_id`, the compact `memberships` claim (`s`
 * scopes, `r` roles, `e` rows of scope index, 22 character id, via index or -1,
 * role indexes) and `authz_ver`.
 */
const hookClaims = {
  aud: "authenticated",
  exp: 1_900_000_000,
  iat: 1_899_996_400,
  iss: "http://127.0.0.1:54321/auth/v1",
  sub: "5f0c1d2e-3a4b-4c5d-8e6f-7a8b9c0d1e2f",
  email: "alice@example.com",
  phone: "",
  app_metadata: { provider: "email", providers: ["email"] },
  user_metadata: {},
  role: "authenticated",
  aal: "aal1",
  amr: [{ method: "password", timestamp: 1_899_996_400 }],
  session_id: "4e3d2c1b-0a99-4877-8665-5f4e3d2c1b0a",
  is_anonymous: false,
  tenant_id: orgA,
  memberships: {
    s: ["organization"],
    r: ["member"],
    e: [[0, "DYxaLj9LTG2On6Gyw9Tl9g", -1, 0]],
  },
  authz_ver: 1,
} as const;

/**
 * The same user after the hook ran out of claim budget: the claim keeps only
 * the active tenant's row and sets the marker, and the source holds the rest.
 */
const truncatedClaims = { ...hookClaims, memberships_truncated: true } as const;

/** Every membership of the user, read only when the claim is truncated. */
function membershipSource(reads: string[]): MembershipSource {
  return {
    name: "test",
    claimsFirst: true,
    membershipsFor: (_principal, options) => {
      reads.push(options.reason ?? "");
      return [orgA, orgB].map((id) => ({
        scope: "organization",
        id,
        roles: ["member"],
      }));
    },
  };
}

type FromClaims = (
  claims: Readonly<Record<string, unknown>> | null,
  query?: { readonly tenant?: string },
) => Promise<PermDock<VocabularyOf<typeof orgPolicy>>>;

/** `fromClaims` of each entry's `definePermDock`, over one membership source. */
const fromClaimsOf: readonly (readonly [
  string,
  (memberships: MembershipSource) => FromClaims,
])[] = [
  [
    "permdock/better-supabase",
    (memberships) => {
      const app = definePermDock(orgPolicy, { memberships });
      return (claims, query) => app.fromClaims(claims, query);
    },
  ],
  [
    "permdock/supabase",
    (memberships) => {
      const app = defineSupabase(orgPolicy, { memberships });
      return (claims, query) => app.fromClaims(claims, query);
    },
  ],
];

/** Admin in `org0`, viewer in every other organisation. */
function commerceUser(count: number): Principal {
  return {
    id: "u-commerce",
    roles: [],
    memberships: Array.from({ length: count }, (_, index) => ({
      scope: "tenant",
      id: `org${String(index)}`,
      roles: [index === 0 ? "admin" : "viewer"],
    })),
  };
}

describe(definePermDock, () => {
  it("owns a version cache per definition and loads the client once", async () => {
    let calls = 0;
    const first = definePermDock(policy, {
      client: () => {
        calls += 1;
        return { id: "admin" };
      },
    });
    const second = definePermDock(policy);
    expect(calls).toBe(0);
    expect(await first.client()).toStrictEqual({ id: "admin" });
    expect(await first.client()).toStrictEqual({ id: "admin" });
    expect(calls).toBe(1);
    expect(first.next().versions).not.toBe(second.next().versions);
    expect(() => second.client()).toThrow(/client option/u);
  });

  it("builds its caches from the cache option and seeds them from a fresh read", async () => {
    const app = definePermDock(policy, { cache: { maxStaleMs: 5000 } });
    const { versions } = app.next();
    expect(versions.maxStaleMs).toBe(5000);
    await app.seed({ principal: "u1", version: 4, fresh: true });
    expect(
      versions.current({ id: "u1" }, () => undefined, { live: false }),
    ).toBe(4);
  });

  it("builds an instance from claims, a subject and a permission map", async () => {
    const app = definePermDock(policy);
    const granted = await app.fromClaims({
      sub: "u1",
      role: "authenticated",
      user_role: "member",
    });
    expect(granted.can(permissions.post.read, { id: "p1" })).toBe(true);
    const server = await app.server({
      subject: granted.subject,
      tenant: "org-1",
      operations: { read: "post.read" },
    });
    expect(server.can(permissions.post.read, { id: "p1" })).toBe(true);
    const states = await app.getPermissions(granted.subject, {
      read: [permissions.post.read, { id: "p1" }],
    });
    expect(states.read?.allowed).toBe(true);
    const gate = app.authorizer();
    expect(gate).toMatchObject({ apiVersion: 1 });
    const next = app.next({
      hooks: {
        delegation: true,
        approvers: {
          "ai-tool": { kind: "permission", permission: "post.read" },
        },
      },
    });
    expect(next.authorization).not.toBe(next.authorizer);
    expect(next.authorization).toMatchObject({
      apiVersion: 1,
      name: "PermDock",
    });
    expect(next.authorization.sessionTags?.("u1")).toStrictEqual([
      "permdock:u1",
    ]);
    expect(next.authorization.delegation).toBeDefined();
    expect(next.authorization.approverOf).toBeDefined();
    expect(next.authorizer).toMatchObject({ apiVersion: 1 });
    expect(next.versions).toBe(app.next().versions);
  });

  it.each(fromClaimsOf)(
    "decodes the hook's claims as permdock/supabase does, from %s",
    async (_, define) => {
      const reads: string[] = [];
      const fromClaims = define(membershipSource(reads));
      const update = orgPermissions.project.update;
      const member = await fromClaims(hookClaims);
      expect(member.can(update, { organization_id: orgA })).toBe(true);
      expect(member.can(update, { organization_id: orgB })).toBe(false);
      expect(reads).toStrictEqual([]);
      const truncated = await fromClaims(truncatedClaims, { tenant: orgB });
      expect(truncated.can(update, { organization_id: orgB })).toBe(true);
      expect(reads).toStrictEqual(["truncated"]);
      const anonymous = await fromClaims(null);
      expect(anonymous.can(update, { organization_id: orgA })).toBe(false);
    },
  );

  it("builds one tenant's snapshot that grows under 100 bytes per membership", async () => {
    const app = definePermDock(tenantPolicy);
    const { getSnapshot } = app.next();
    const sizes: number[] = [];
    for (const count of [1, 50, 150]) {
      const snapshot = await getSnapshot(
        { principal: commerceUser(count), context: {} },
        { tenant: "org0", omitAssignable: true, omitStatic: true },
      );
      expect(snapshot.tenants).toStrictEqual(["org0"]);
      expect(snapshot.subject.principal?.memberships).toHaveLength(count);
      expect(snapshot.static?.held).toStrictEqual([["admin", 0]]);
      sizes.push(JSON.stringify(snapshot).length);
    }
    const [, fifty = 0, last = 0] = sizes;
    expect((last - fifty) / 100).toBeLessThan(100);
    const none = await getSnapshot(
      { principal: commerceUser(3), context: {} },
      { tenant: null },
    );
    expect(none.tenants).toStrictEqual([]);
  });

  it("types every instance member as PermDock of the policy vocabulary", () => {
    const app = definePermDock(policy);
    expectTypeOf<
      Awaited<ReturnType<(typeof app)["getPermDock"]>>
    >().toEqualTypeOf<PermDock<Vocabulary>>();
    expectTypeOf<
      Awaited<ReturnType<(typeof app)["fromClaims"]>>
    >().toEqualTypeOf<PermDock<Vocabulary>>();
    expectTypeOf<
      Awaited<ReturnType<(typeof app)["fromApiKey"]>>
    >().toEqualTypeOf<PermDock<Vocabulary>>();
    expectTypeOf<Awaited<ReturnType<(typeof app)["server"]>>>().toEqualTypeOf<
      PermDock<Vocabulary>
    >();
  });

  it("keeps no module-level mutable state in either definition entry", () => {
    // Invariant 7: one Fluid Compute instance serves concurrent requests, so a
    // module-level Map, Set, WeakMap or `let` would leak one subject into the next.
    for (const file of [
      "../../src/better-supabase/define-permdock.ts",
      "../../src/app/define-permdock.ts",
    ]) {
      const source = readFileSync(new URL(file, import.meta.url), "utf8");
      expect(source).not.toMatch(
        /^(?:const|let|var)\s+\w+(?::[^=]+)?=\s*new\s+(?:Weak)?(?:Map|Set)\b/mu,
      );
      expect(source).not.toMatch(/^let\s/mu);
    }
  });

  it("skips custom-role reads for declared roles when using a lazy client", async () => {
    const calls: string[] = [];
    const client = {
      schema: () => ({
        rpc: (fn: string) => {
          calls.push(fn);
          if (fn === "authz_version_for") {
            return Promise.resolve({ data: 1, error: null });
          }
          if (fn === "custom_roles_version_for") {
            return Promise.resolve({ data: 1, error: null });
          }
          return Promise.resolve({
            data: {
              active: true,
              authzVersion: 1,
              customRoles: [
                {
                  grants: [{ effect: "allow", permission: "project.update" }],
                  name: "dispatcher",
                  scope: "organization",
                  tenant: orgA,
                },
              ],
              id: hookClaims.sub,
              memberships: [
                { id: orgA, roles: ["dispatcher"], scope: "organization" },
              ],
              roles: [],
            },
            error: null,
          });
        },
      }),
    };

    const app = definePermDock(orgPolicy, { client: () => client });
    const declared = await app.fromClaims(hookClaims);
    expect(
      declared.can(orgPermissions.project.update, { organization_id: orgA }),
    ).toBe(true);
    expect(calls).toStrictEqual(["authz_version_for"]);

    calls.length = 0;
    const customApp = definePermDock(orgPolicy, { client: () => client });
    const custom = await customApp.fromClaims({
      ...hookClaims,
      memberships: {
        s: ["organization"],
        r: ["dispatcher"],
        e: [[0, "DYxaLj9LTG2On6Gyw9Tl9g", -1, 0]],
      },
    });
    expect(
      custom.can(orgPermissions.project.update, { organization_id: orgA }),
    ).toBe(true);
    expect(calls).toContain("subject_for");
  });

  it("skips authz_version_for on write intent when staleTokens is refused-by-database", async () => {
    const tenantId = "0d8c5a2e-3f4b-4c6d-8e9f-a1b2c3d4e5f6";
    const perms = definePermissions({
      project: resource({
        actions: ["update"],
        relations: {
          org: { field: "organization_id", memberOf: "organization" },
        },
      }),
    });
    const writePolicy = definePolicy(perms, {
      scopes: { organization: { key: "organization_id" } },
      roles: [
        role("member", [allow(perms.project.update)], { on: "organization" }),
      ],
      subject: (user: Principal | null) => user,
    });
    const calls: string[] = [];
    const client = {
      schema: () => ({
        rpc: (name: string) => {
          calls.push(name);
          return Promise.resolve({
            data: name === "authz_version_for" ? 7 : null,
            error: null,
          });
        },
      }),
    };
    const jwtClaims = {
      sub: "00000000-0000-4000-8000-0000000000a1",
      role: "authenticated",
      authz_ver: 7,
      iat: Math.floor(Date.now() / 1000),
      tenant_id: tenantId,
      memberships: {
        s: ["organization"],
        r: ["member"],
        e: [[0, "DYxaLj9LTG2On6Gyw9Tl9g", -1, 0]],
      },
    };

    const refused = definePermDock(writePolicy, {
      client: () => client,
      staleTokens: "refused-by-database",
    });
    const writeClaims = await refused.fromClaims(jwtClaims, {
      intent: "write",
    });
    expect(
      writeClaims.can(perms.project.update, { organization_id: tenantId }),
    ).toBe(true);
    const writeSession = await refused.permdockFor(
      { kind: "user", claims: jwtClaims },
      { tenant: tenantId, intent: "write" },
    );
    expect(
      writeSession.can(perms.project.update, { organization_id: tenantId }),
    ).toBe(true);
    expect(calls).toStrictEqual([]);

    // Missing authz_ver still checks authz_version_for.
    const { authz_ver: _omit, ...withoutVer } = jwtClaims;
    await refused.fromClaims(withoutVer, { intent: "write" });
    expect(calls).toContain("authz_version_for");

    // Default ("check") still reads authz_version_for on write intent.
    calls.length = 0;
    const checked = definePermDock(writePolicy, { client: () => client });
    await checked.fromClaims(jwtClaims, { intent: "write" });
    expect(calls).toContain("authz_version_for");
  });
});
