import { parse } from "pgsql-parser";
import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import { rowHelpersSql } from "../../src/cli/rls/rows.ts";
import { compileGrants } from "../../src/cli/sql/compile.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  deny,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  asset: resource({
    actions: ["read", "update", "publish"],
    relations: { tenant: { field: "tenant_id", memberOf: "tenant" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "tenant_id" } },
  subject: () => null,
  roles: [
    role("approver", [allow(permissions.asset.read)], { on: "tenant" }),
    role(
      "editor",
      [
        allow(permissions.asset.read),
        allow(permissions.asset.update, {
          where: { status: { ne: "archived" } },
        }),
        allow(permissions.asset.publish, { approval: { by: ["approver"] } }),
        deny(permissions.asset.publish, { where: { status: "archived" } }),
      ],
      { on: "tenant" },
    ),
  ],
});

describe("permitted_<resource>_row_keys", () => {
  it("writes permitted_<resource>_row_keys with granted and approval-required arms", async () => {
    const warnings: string[] = [];
    const ctx: RlsSqlContext = {
      dialect: "supabase",
      scopes: scopeList(policy.scopes),
      tenantClaim: "tenant_id",
      gucPrefix: "app",
      actions: { publish: "none" },
    };
    const compiled = compileGrants(
      policy,
      ctx,
      undefined,
      warnings,
      false,
      true,
    );
    const sql = rowHelpersSql(
      ctx,
      policy,
      [...compiled.branches, ...compiled.actionBranches],
      ["asset"],
      undefined,
      warnings,
      [...compiled.branches, ...compiled.actionBranches],
      compiled.approvalBranches,
    );

    expect(sql).toContain(
      'create or replace function "permdock".permitted_asset_row_keys(p_ids uuid[], p_keys text[] default null)',
    );
    expect(sql).toContain("returns table (id uuid, key text, outcome text)");
    expect(sql).toContain("'approval-required'");
    expect(sql).toContain("asset.publish#approval");
    expect(sql).toContain(
      'grant execute on function "permdock".permitted_asset_row_keys(uuid[], text[]) to authenticated;',
    );
    // Plain table branches must never carry approval grants.
    expect(
      compiled.branches.some(
        (branch) => branch.grantKey?.includes("#approval") === true,
      ),
    ).toBe(false);
    // The return query CTE must parse as valid Postgres SQL (no stray commas).
    const queryMatch = /return query\n([\s\S]*?);\nend\n\$\$;/u.exec(sql);
    expect(queryMatch).not.toBeNull();
    await expect(parse(queryMatch?.[1] ?? "")).resolves.toBeDefined();
  });
});
