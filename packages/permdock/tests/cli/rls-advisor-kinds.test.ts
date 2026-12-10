import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import { helpersSql } from "../../src/cli/rls/helpers.ts";
import { ownershipRules } from "../../src/cli/rls/ownership.ts";
import { compileGrants } from "../../src/cli/sql/compile.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  advisorAccess,
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";

const Row = {
  "~standard": {
    version: 1,
    vendor: "test",
    validate: (value: unknown) => ({ value }),
  },
} as const;

const permissions = definePermissions({
  invoice: resource(Row, {
    id: "id",
    actions: ["read", "update"],
    relations: { org: { field: "org_id", memberOf: "organization" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { organization: { key: "org_id" } },
  // SAFETY: SQL generation never calls the subject mapper.
  subject: (user: unknown) => user as never,
  roles: [
    role("staff", [allow(permissions.invoice.update)], { on: "organization" }),
    advisorAccess({
      role: "accountant",
      on: "organization",
      kind: "accountant",
      from: "organization",
      maxDuration: 86_400,
      grants: [allow(permissions.invoice.read)],
    }),
  ],
});

const scopes = scopeList(policy.scopes);

function sqlFor(
  authorize: "database" | "jwt",
  expiresAt: string | null = "expires_at",
): string {
  const ownership = ownershipRules(policy, scopes);
  const table = {
    table: "memberships",
    user: "user_id",
    role: "role",
    via: "via",
    columns: { organization: "org_id" },
    ...(expiresAt === null ? {} : { expiresAt }),
  };
  const ctx: RlsSqlContext = {
    dialect: "supabase",
    tenantClaim: "tenant_id",
    scopes,
    gucPrefix: "app",
    tenantType: "text",
    actions: { accept: "none", disable: "none", pay: "none" },
    authorize,
    ...(authorize === "database"
      ? { memberships: { scopes: { organization: table } } }
      : {}),
    ...(ownership === undefined ? {} : { ownership }),
  };
  const compiled = compileGrants(policy, ctx, undefined, [], false);
  return helpersSql(ctx, compiled.rolePermissions, { userRoles: true });
}

function fn(sql: string, name: string): string {
  const start = sql.indexOf(`create or replace function "permdock".${name}(`);
  const end = sql.indexOf("\n\n", start);
  return start === -1 ? "" : sql.slice(start, end === -1 ? undefined : end);
}

describe("advisor kinds in the RLS helpers", () => {
  it("lists the advisor kinds as closed", () => {
    expect(ownershipRules(policy, scopes)?.closed).toStrictEqual([
      "accountant",
    ]);
  });

  it.each(["database", "jwt"] as const)(
    "keeps a role without for off an advisor membership (%s)",
    (authorize) => {
      const ids = fn(sqlFor(authorize), "permitted_organization_ids");
      expect(ids).toMatch(/when 'accountant' then/u);
      expect(ids).toContain(`<> all(array['accountant']::text[])`);
    },
  );

  it("needs an expiry on an advisor membership row", () => {
    const ids = fn(sqlFor("database"), "permitted_organization_ids");
    expect(ids).toContain(
      `(m."expires_at" is not null or coalesce(m."via"::text, '') <> all(array['accountant']::text[]))`,
    );
  });

  it("needs an expiry on an advisor membership claim", () => {
    const ids = fn(sqlFor("jwt"), "permitted_organization_ids");
    expect(ids).toContain(
      `(jsonb_typeof(m -> 'expires_at') = 'number' or coalesce(m ->> 'via', '') <> all(array['accountant']::text[]))`,
    );
  });

  it("grants an advisor row nothing when the table has no expiry column", () => {
    const ids = fn(sqlFor("database", null), "permitted_organization_ids");
    expect(ids).toContain(
      `and coalesce(m."via"::text, '') <> all(array['accountant']::text[])`,
    );
  });
});
