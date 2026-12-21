import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import { graphPlan, graphSql } from "../../src/cli/rls/graph.ts";
import { inheritTargets } from "../../src/cli/rls/rows.ts";
import { relatedSql, renderGraphSql } from "../../src/conditions/graph-sql.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  inherit,
  relation,
  resource,
} from "../../src/index.ts";

const uuid = z.uuid();

const permissions = definePermissions({
  team: resource(z.object({ id: z.number() }), {
    actions: ["read"],
    relations: {
      member: { edge: "team_members", object: "team_id", subject: "user_id" },
    },
  }),
  connection: resource(
    z.object({
      id: uuid,
      user_ids: z.array(uuid).nullable(),
      team_ids: z.array(z.number()).nullable(),
    }),
    {
      actions: { audience: { readOnly: true } },
      relations: {
        userMember: { array: "user_ids" },
        teamMember: {
          array: "team_ids",
          group: { resource: "team", relation: "member" },
        },
        member: { includes: ["userMember", "teamMember"] },
      },
    },
  ),
  arrayThread: resource(z.object({ id: uuid, connection_id: uuid }), {
    actions: { read: { readOnly: true } },
    parent: { field: "connection_id", resource: "connection" },
  }),
  arrayMessage: resource(z.object({ id: uuid, thread_id: uuid }), {
    actions: { read: { readOnly: true } },
    links: { thread: { field: "thread_id", resource: "arrayThread" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { organization: { key: "organization_id" } },
  grants: [
    allow(permissions.connection.audience, {
      to: relation(permissions.connection, "member"),
    }),
    allow(permissions.arrayThread.read, {
      to: inherit(permissions.connection.audience, { through: "parent" }),
    }),
    allow(permissions.arrayMessage.read, {
      to: inherit(permissions.arrayThread.read, { through: ["thread"] }),
    }),
  ],
  subject: (user: { id: string }) => ({ id: user.id }),
});

function ctx(
  idTypes: Readonly<Record<string, "uuid" | "bigint" | "text">>,
): RlsSqlContext {
  return {
    dialect: "supabase",
    authorize: "database",
    tenantClaim: "tenant_id",
    gucPrefix: "app",
    scopes: scopeList(policy.scopes),
    idTypes,
  };
}

describe("array relation SQL compilation and helper ordering", () => {
  it("emits team helper before connection helper and uses typed array operators in RLS SQL", () => {
    const plan = graphPlan(policy);
    const sql = graphSql(ctx({ "*": "uuid", team: "bigint" }), plan, {});
    const teamIdx = sql.indexOf('function "permdock".permitted_team_ids');
    const connIdx = sql.indexOf('function "permdock".permitted_connection_ids');
    expect(teamIdx).toBeGreaterThan(-1);
    expect(connIdx).toBeGreaterThan(teamIdx);
    expect(sql).toContain('= any(t1."user_ids")');
    expect(sql).toContain(
      't1."team_ids" && array(select "permdock".permitted_team_ids(\'member\'))',
    );
    expect(sql).not.toContain('t1."team_ids"::text[]');
  });

  it("casts the array column to text[] when the group resource idType is text", () => {
    const plan = graphPlan(policy);
    const sql = graphSql(ctx({ "*": "text" }), plan, {});
    expect(sql).toContain(
      't1."team_ids"::text[] && array(select "permdock".permitted_team_ids(\'member\'))',
    );
  });

  it("compiles direct and grouped array relations in ORM graph SQL", () => {
    const parts = relatedSql(
      {
        op: "related",
        field: "id",
        resource: "connection",
        relation: "member",
        depth: 0,
      },
      { resources: policy.resources, tables: {} },
    );
    const rendered = renderGraphSql(parts, {
      column: (col) => `"${col}"`,
      placeholder: (index) => `$${String(index)}`,
      subject: "00000000-0000-4000-8000-000000000004",
    });
    expect(rendered.sql).toContain('= any(t1."user_ids")');
    expect(rendered.sql).toContain('t2."team_ids"::text[] && array(');
    expect(rendered.values).toContain("00000000-0000-4000-8000-000000000004");
  });

  it("topologically orders inheritTargets so parent row helpers precede child row helpers", () => {
    // "arrayThread" sorts alphabetically before "connection", yet arrayThread inherits from connection.
    expect(inheritTargets(policy)).toStrictEqual(["connection", "arrayThread"]);
  });
});
