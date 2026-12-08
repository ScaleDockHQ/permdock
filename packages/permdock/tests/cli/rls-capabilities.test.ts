import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import { capabilityAccessSql } from "../../src/cli/rls/capabilities.ts";
import { helpersSql } from "../../src/cli/rls/helpers.ts";
import { assemblePolicies } from "../../src/cli/rls/policies.ts";
import { rowConditionCoverage } from "../../src/cli/rls/row-coverage.ts";
import { compileGrants } from "../../src/cli/sql/compile.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  assurance,
  definePermissions,
  definePolicy,
  relation,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  quote: resource({
    actions: ["read", "accept"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  folder: resource({ actions: ["read"] }),
  file: resource({
    parent: { field: "folderId", resource: "folder" },
    actions: ["read", "update"],
  }),
});
const policy = definePolicy(permissions, {
  subject: () => null,
  scopes: { tenant: { key: "orgId" } },
  roles: [
    role("staff", [allow(permissions.quote.read)], { on: "tenant" }),
    role(
      "guest",
      [allow(permissions.quote.read, { where: { status: "sent" } })],
      { on: permissions.quote },
    ),
    role("commenter", [allow(permissions.file.read)], {
      on: permissions.folder,
    }),
  ],
});
const base: RlsSqlContext = {
  dialect: "supabase",
  tenantClaim: "tenant_id",
  scopes: scopeList(policy.scopes),
  gucPrefix: "app",
  actions: { accept: "none" },
};

function generate(ctx: RlsSqlContext) {
  const warnings: string[] = [];
  const compiled = compileGrants(policy, ctx, undefined, warnings, false);
  return {
    warnings,
    helpers: helpersSql(ctx, compiled.rolePermissions, { userRoles: false }),
    policies: assemblePolicies(compiled.branches, { perRole: false }),
  };
}

describe("rls generate --capabilities", () => {
  it("reaches link-only resource roles through anon policies", () => {
    const { policies, helpers, warnings } = generate({
      ...base,
      capabilities: true,
    });
    expect(
      policies.map((item) => [item.name, item.roles.join(","), item.using]),
    ).toStrictEqual([
      [
        "quote_select",
        "authenticated",
        `"orgId" = any(array(select "permdock".permitted_tenant_ids('quote.read')))`,
      ],
      [
        "quote_select_anon",
        "anon",
        `("id"::text = any(array(select "permdock".permdock_capability_ids('quote', 'guest', 'quote.read')))) and ("status" = 'sent')`,
      ],
      [
        "file_select_anon",
        "anon",
        `"folderId"::text = any(array(select "permdock".permdock_capability_ids('folder', 'commenter', 'file.read')))`,
      ],
    ]);
    expect(warnings).toStrictEqual([
      "no quote memberships table: only link capabilities reach guest/quote.read",
      "no folder memberships table: only link capabilities reach commenter/file.read",
    ]);
    expect(helpers).toContain(
      `create or replace function "permdock".permdock_capability_ids(p_resource text, p_role text, p_permission text)`,
    );
    expect(helpers).toContain(`((select auth.jwt()) -> 'capability')`);
    expect(helpers).toContain(
      `grant execute on function "permdock".permdock_capability_ids(text, text, text) to anon, authenticated;`,
    );
    expect(helpers).toContain(
      `grant usage on schema "permdock" to anon, authenticated;`,
    );
    expect(helpers).not.toMatch(/service_role/u);
  });

  it("keeps member branches next to link branches when a table is mapped", () => {
    const { policies, warnings } = generate({
      ...base,
      capabilities: true,
      memberships: {
        resource: {
          quote: {
            table: "quote_members",
            id: "quote_id",
            user: "user_id",
            role: "role",
          },
        },
      },
    });
    const select = policies.find((item) => item.name === "quote_select");
    expect(select?.using).toContain("quote_members");
    expect(policies.some((item) => item.name === "quote_select_anon")).toBe(
      true,
    );
    expect(warnings).toStrictEqual([
      "no folder memberships table: only link capabilities reach commenter/file.read",
    ]);
  });

  it("emits no capability objects without the flag", () => {
    expect(() => generate(base)).toThrow(/memberships table mapping/u);
    const { helpers, policies } = generate({
      ...base,
      memberships: {
        resource: {
          quote: {
            table: "quote_members",
            id: "quote_id",
            user: "user_id",
            role: "role",
          },
          folder: {
            table: "folder_members",
            id: "folder_id",
            user: "user_id",
            role: "role",
          },
        },
      },
    });
    expect(helpers).not.toContain("permdock_capability_ids");
    expect(helpers).toContain(
      `grant usage on schema "permdock" to authenticated;`,
    );
    expect(policies.every((item) => !item.roles.includes("anon"))).toBe(true);
  });

  it("gives no link branch to a role whose for omits link", () => {
    const anonNames = (kinds: readonly string[]) =>
      generate({
        ...base,
        capabilities: true,
        ownership: { kinds: { guest: kinds }, assigns: [], counted: [] },
      })
        .policies.filter((item) => item.roles.includes("anon"))
        .map((item) => item.name);
    expect(anonNames(["staff"])).not.toContain("quote_select_anon");
    expect(anonNames(["link"])).toContain("quote_select_anon");
  });
});

describe("rls generate with resource roles that set for", () => {
  const members = (via?: string) => ({
    table: "folder_members",
    id: "folder_id",
    user: "user_id",
    role: "role",
    ...(via === undefined ? {} : { via }),
  });
  const select = (via?: string) =>
    generate({
      ...base,
      memberships: {
        resource: {
          quote: { ...members(via), table: "quote_members", id: "quote_id" },
          folder: members(via),
        },
      },
      ownership: { kinds: { commenter: ["staff"] }, assigns: [], counted: [] },
    }).policies.find((item) => item.name === "file_select")?.using;

  it("checks the membership kind column", () => {
    expect(select("via")).toContain(
      `coalesce(m."via"::text, '') = any(array['staff']::text[])`,
    );
  });

  it("holds the role for nothing without a kind column", () => {
    expect(select()).toMatch(/\band false\b/u);
    expect(select()).not.toContain("coalesce(null");
  });

  it("leaves a resource role without for unfiltered", () => {
    const quote = generate({
      ...base,
      memberships: {
        resource: {
          quote: { ...members("via"), table: "quote_members", id: "quote_id" },
          folder: members("via"),
        },
      },
      ownership: { kinds: { commenter: ["staff"] }, assigns: [], counted: [] },
    }).policies.find((item) => item.name === "quote_select")?.using;
    expect(quote).toContain("quote_members");
    expect(quote).not.toContain("coalesce");
  });
});

describe(rowConditionCoverage, () => {
  it("lists a string where and a relation named after a scope", () => {
    expect(rowConditionCoverage(policy)["quote.read"]).toStrictEqual({
      equalities: ["status = 'sent'"],
      relations: [],
    });
    const related = definePolicy(permissions, {
      subject: () => null,
      scopes: { org: { key: "orgId" } },
      grants: [
        allow(permissions.quote.read, {
          to: relation(permissions.quote, "org"),
        }),
      ],
    });
    expect(rowConditionCoverage(related)).toStrictEqual({
      "quote.read": { equalities: [], relations: ["org"] },
    });
    const unnamed = definePolicy(permissions, {
      subject: () => null,
      scopes: { tenant: { key: "orgId" } },
      grants: [
        allow(permissions.quote.read, {
          to: relation(permissions.quote, "org"),
        }),
      ],
    });
    expect(rowConditionCoverage(unnamed)).toStrictEqual({});
  });

  it("marks an assurance grantee as covered by permdock_assurance_met", () => {
    const stepUp = definePolicy(permissions, {
      subject: () => null,
      scopes: { tenant: { key: "orgId" } },
      roles: [
        role(
          "owner",
          [
            allow(permissions.quote.accept, {
              where: { status: "sent" },
              to: ["owner", assurance({ acr: ["aal2"] })],
            }),
          ],
          { on: "tenant" },
        ),
      ],
    });
    expect(rowConditionCoverage(stepUp)["quote.accept"]).toStrictEqual({
      equalities: ["status = 'sent'"],
      relations: [],
      assurance: true,
    });
  });
});

describe(capabilityAccessSql, () => {
  it("casts the claim ids to a typed column, so its index serves the array", () => {
    expect(
      capabilityAccessSql(
        { ...base, columnTypes: { id: "uuid" } },
        "id",
        "quote",
        "guest",
        "quote.read",
      ),
    ).toBe(
      `"id" = any(array(select c.id::uuid from "permdock".permdock_capability_ids('quote', 'guest', 'quote.read') as c(id)))`,
    );
    expect(
      capabilityAccessSql(base, "id", "quote", "guest", "quote.read"),
    ).toBe(
      `"id"::text = any(array(select "permdock".permdock_capability_ids('quote', 'guest', 'quote.read')))`,
    );
  });
});
