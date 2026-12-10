import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";
import type { RelatedCondition } from "../../src/conditions/ast.ts";

import { closureDepths, graphPlan, graphSql } from "../../src/cli/rls/graph.ts";
import { compileConditionSql } from "../../src/cli/sql/conditions.ts";
import { relatedSql, renderGraphSql } from "../../src/conditions/graph-sql.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  relation,
  resource,
} from "../../src/index.ts";

const id = z.uuid();

const permissions = definePermissions({
  asset: resource(z.object({ id, parentId: id.nullable() }), {
    actions: ["read"],
    parent: { field: "parentId", resource: "asset" },
    relations: {
      owner: {
        edge: "asset_owners",
        startsAt: "starts_at",
        expiresAt: "ends_at",
      },
      keeper: {
        principal: "keeperId",
        period: { startsAt: "kept_from", expiresAt: "kept_until" },
      },
    },
  }),
  workOrder: resource(z.object({ id, assetId: id, createdAt: z.string() }), {
    actions: ["read", "update"],
    links: { asset: { field: "assetId", resource: "asset" } },
  }),
});

const policy = definePolicy(permissions, {
  grants: [
    allow(permissions.workOrder.read, {
      to: relation(permissions.asset, "owner", {
        through: ["asset"],
        at: "createdAt",
      }),
    }),
    allow(permissions.workOrder.update, {
      to: relation(permissions.asset, "owner", { through: ["asset"] }),
    }),
  ],
  subject: () => null,
});

function context(): RlsSqlContext {
  const plan = graphPlan(policy);
  return {
    dialect: "supabase",
    scopes: scopeList(policy.scopes),
    tenantClaim: "tenant_id",
    gucPrefix: "app",
    graph: { closures: closureDepths(plan), resources: policy.resources },
  };
}

const timed: RelatedCondition = {
  op: "related",
  resource: "asset",
  relation: "owner",
  field: "assetId",
  depth: 0,
  hops: [{ link: "asset", resource: "asset" }],
  at: "createdAt",
};

describe("relation(..., { at }) in RLS", () => {
  it("plans an _at helper only for the relation a timed grant reads", () => {
    const entry = graphPlan(policy).get("asset");
    expect([...(entry?.relations ?? [])]).toStrictEqual(["owner"]);
    expect([...(entry?.timed ?? [])]).toStrictEqual(["owner"]);
  });

  it("emits a security definer helper that compares the window with p_at", () => {
    const sql = graphSql(context(), graphPlan(policy), undefined);
    expect(sql).toContain(
      `create or replace function "permdock".permitted_asset_ids_at(p_relation text, p_at timestamptz)`,
    );
    expect(sql).toContain(
      `and (e1."starts_at" is null or e1."starts_at" <= p_at) and (e1."ends_at" is null or e1."ends_at" > p_at)`,
    );
    expect(sql).toContain(
      `and (e1."starts_at" is null or e1."starts_at" <= now()) and (e1."ends_at" is null or e1."ends_at" > now())`,
    );
    expect(sql).toContain(
      `grant execute on function "permdock".permitted_asset_ids_at(text, timestamptz) to authenticated;`,
    );
  });

  it("passes the row's own column to the helper", () => {
    expect(compileConditionSql(timed, context())).toBe(
      `coalesce("assetId" in (select "permdock".permitted_asset_ids_at('owner', "createdAt"::timestamptz)), false)`,
    );
    const { hops: _hops, ...own } = timed;
    expect(compileConditionSql({ ...own, field: "id" }, context())).toBe(
      `"id"::uuid in (select "permdock".permitted_asset_ids_at('owner', "createdAt"::timestamptz))`,
    );
  });

  it("refuses a field named like a closure column", () => {
    const { hops: _hops, ...own } = timed;
    expect(() =>
      compileConditionSql({ ...own, field: "id", at: "depth" }, context()),
    ).toThrow(/closure table column/u);
  });

  it("compares a principal period with the row's column in the inline query", () => {
    const { sql } = renderGraphSql(
      relatedSql(
        { ...timed, relation: "keeper" },
        { resources: policy.resources },
      ),
      {
        subject: "u",
        placeholder: (index) => `$${String(index)}`,
        column: (name) => `"t"."${name}"`,
      },
    );
    expect(sql).toBe(
      `coalesce("t"."assetId"::text in (select t1."id"::text as id from "asset" t1 where t1."keeperId" = $1 and (t1."kept_from" is null or t1."kept_from" <= "t"."createdAt") and (t1."kept_until" is null or t1."kept_until" > "t"."createdAt")), false)`,
    );
  });
});
