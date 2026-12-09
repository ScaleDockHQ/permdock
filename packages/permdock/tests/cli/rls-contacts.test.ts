import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import { contactRoleFindings } from "../../src/cli/doctor/contact-roles.ts";
import { fixtureMemberships, fixtureSubject } from "../../src/cli/fixtures.ts";
import { contactPlan } from "../../src/cli/rls/contacts.ts";
import { helpersSql } from "../../src/cli/rls/helpers.ts";
import { ownershipRules } from "../../src/cli/rls/ownership.ts";
import { compileGrants } from "../../src/cli/sql/compile.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  resource,
  role,
} from "../../src/index.ts";

const Quote = {
  "~standard": {
    version: 1,
    vendor: "test",
    validate: (value: unknown) => ({ value }),
  },
} as const;

const permissions = definePermissions({
  quote: resource(Quote, {
    id: "id",
    actions: ["read", "update", "accept"],
    relations: { customer: { field: "customer_id", memberOf: "customer" } },
  }),
});

const roles = defineRoles({
  buyer: { on: "customer" },
  signer: { on: "customer" },
  agent: { on: "customer" },
});

const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { customer: { key: "customer_id" } },
    // SAFETY: SQL generation never calls the subject mapper.
    subject: (user: unknown) => user as never,
    roles: [
      role(roles.buyer, [
        allow(permissions.quote.read),
        allow(permissions.quote.update),
      ]),
      role(roles.signer, [allow(permissions.quote.accept)], {
        on: "customer",
        for: ["contact"],
      }),
      role(roles.agent, [allow(permissions.quote.update)], {
        on: "customer",
        for: ["staff"],
      }),
    ],
  },
);

const scopes = scopeList(policy.scopes);
const memberships = {
  scopes: {
    customer: {
      table: "customer_members",
      user: "user_id",
      role: "role",
      via: "via",
      columns: { customer: "customer_id" },
    },
  },
};

function sqlFor(contacts: boolean, authorize: "database" | "jwt"): string {
  const plan = contacts ? contactPlan(policy, { via: "contact" }) : undefined;
  const ownership = ownershipRules(policy, scopes);
  const ctx: RlsSqlContext = {
    dialect: "supabase",
    tenantClaim: "tenant_id",
    scopes,
    gucPrefix: "app",
    tenantType: "text",
    actions: { accept: "none", disable: "none", pay: "none" },
    authorize,
    ...(authorize === "database" ? { memberships } : {}),
    ...(ownership === undefined ? {} : { ownership }),
    ...(plan === undefined ? {} : { contacts: plan }),
  };
  const compiled = compileGrants(policy, ctx, undefined, [], false);
  return helpersSql(ctx, compiled.rolePermissions, { userRoles: true });
}

function fn(sql: string, name: string): string {
  const start = sql.indexOf(`create or replace function "permdock".${name}(`);
  const end = sql.indexOf("\n\n", start);
  return start === -1 ? "" : sql.slice(start, end === -1 ? undefined : end);
}

describe("the contact plan", () => {
  it("lists the write keys, the keys no read-only hint covers, and the contact roles", () => {
    expect(contactPlan(policy, { via: "contact" })).toStrictEqual({
      roles: ["signer"],
      via: "contact",
      writeKeys: ["quote.accept", "quote.update"],
    });
  });

  it("defaults the kind to contact", () => {
    expect(contactPlan(policy, {})?.via).toBe("contact");
  });

  it("is absent without the option", () => {
    expect(contactPlan(policy, undefined)).toBeUndefined();
  });
});

describe("rls.contacts in the helpers", () => {
  it.each(["database", "jwt"] as const)(
    "drops write keys of a role without for on a contact membership (%s)",
    (authorize) => {
      const ids = fn(sqlFor(true, authorize), "permitted_customer_ids");
      expect(ids).toContain(`'contact'`);
      expect(ids).toContain(`'quote.accept'`);
      expect(ids).toContain(`'quote.update'`);
      expect(ids).not.toContain(`'quote.read'`);
      expect(ids).toMatch(/when 'signer' then/u);
    },
  );

  it.each(["database", "jwt"] as const)(
    "changes nothing without the option (%s)",
    (authorize) => {
      const ids = fn(sqlFor(false, authorize), "permitted_customer_ids");
      expect(ids).not.toContain(`'quote.update'`);
    },
  );
});

describe("PD165", () => {
  it("names a scoped role that writes and has no for, in an app with contacts", () => {
    const findings = contactRoleFindings(policy, true);
    expect(
      findings.map(({ code, severity }) => [code, severity]),
    ).toStrictEqual([["PD165", "warning"]]);
    expect(findings[0]?.message).toContain("role buyer");
    expect(findings[0]?.message).toContain("quote.update");
    expect(findings[0]?.fix).toBe(
      "add for: ['staff'] if only members hold buyer, or for: ['contact'] if contacts may write through it",
    );
  });

  it("reads a role that lists contact as the sign of contacts", () => {
    expect(contactRoleFindings(policy, false)).toHaveLength(1);
  });

  it("stays quiet without contacts", () => {
    const quiet = definePolicy(
      { permissions, roles },
      {
        scopes: { customer: { key: "customer_id" } },
        // SAFETY: SQL generation never calls the subject mapper.
        subject: (user: unknown) => user as never,
        roles: [
          role(roles.buyer, [allow(permissions.quote.update)], {
            on: "customer",
          }),
        ],
      },
    );
    expect(contactRoleFindings(quiet, false)).toStrictEqual([]);
    expect(contactRoleFindings(quiet, true)).toHaveLength(1);
  });
});

describe("fixture subjects of kind contact", () => {
  const subject = {
    id: "c1",
    kind: "contact" as const,
    memberships: [
      { on: { resource: "quote", id: "q1" }, roles: ["buyer"], via: "staff" },
    ],
  };

  it("holds the memberships as via contact", () => {
    expect(fixtureMemberships(subject).map(({ via }) => via)).toStrictEqual([
      "contact",
    ]);
    expect(
      fixtureMemberships({ id: "u1", memberships: subject.memberships }).map(
        ({ via }) => via,
      ),
    ).toStrictEqual(["staff"]);
  });

  it("is a contact principal in process", () => {
    expect(fixtureSubject(subject).principal?.kind).toBe("contact");
    expect(fixtureSubject({ id: "u1" }).principal?.kind).toBeUndefined();
  });
});
