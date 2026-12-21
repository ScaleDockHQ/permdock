import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";

import {
  followPolicies,
  treeHelperSql,
  walkChainSql,
} from "../../src/cli/rls/follows.ts";
import { tablelessResources } from "../../src/cli/sql/tables.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  relation,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  job: resource({
    actions: ["read", "update"],
    parent: { field: "managerId", resource: "job" },
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});

const policy = definePolicy(permissions, { subject: () => null });

const ctx: RlsSqlContext = {
  dialect: "supabase",
  scopes: scopeList(undefined),
  tenantClaim: "tenant_id",
  gucPrefix: "app",
};

const tables = {
  job: {
    table: "public.jobs",
    also: ["jobParty"],
    follows: { "public.job_parties": "job_id" },
    walk: "recursive",
    user: "ownerId",
  },
} as const;

describe("rls.tables follows and walk", () => {
  it("gives an also resource no policies of its own", () => {
    expect(tablelessResources(tables)).toStrictEqual(new Set(["jobParty"]));
  });

  it("writes child policies over a set of parent rows and no child permission", () => {
    const policies = followPolicies(ctx, policy, tables);
    expect(policies.map((item) => item.command)).toStrictEqual([
      "select",
      "insert",
      "update",
      "delete",
    ]);
    const select = policies[0];
    expect(select?.table).toBe("public.job_parties");
    expect(select?.using).toBe(
      `"job_parties"."job_id" = any(array(select null::uuid where false))`,
    );
    const joined = policies
      .flatMap((item) => [item.using ?? "", item.check ?? ""])
      .join(" ");
    expect(joined).not.toContain("can_job");
    expect(joined).not.toContain("jobParty");
  });

  it("reads the whole parent set once per statement for a permission no tenant leads", () => {
    const related = definePolicy(permissions, {
      grants: [
        allow([permissions.job.read, permissions.job.update], {
          to: relation(permissions.job, "org"),
        }),
      ],
      subject: () => null,
    });
    const [select, insert] = followPolicies(ctx, related, tables);
    expect(select?.using).toBe(
      `"job_parties"."job_id" = any(array(select r from "permdock".permitted_job_rows('job.read') r))`,
    );
    expect(insert?.check).toBe(
      `"job_parties"."job_id" = any(array(select r from "permdock".permitted_job_rows('job.update') r))`,
    );
  });

  it("reads the parent set one tenant at a time when every allow is a root-scope role", () => {
    const rooted = definePolicy(permissions, {
      scopes: { tenant: { key: "orgId" } },
      roles: [role("member", [allow(permissions.job.read)], { on: "tenant" })],
      subject: () => null,
    });
    const [select] = followPolicies(
      { ...ctx, scopes: scopeList(rooted.scopes) },
      rooted,
      tables,
    );
    expect(select?.using).toBe(
      `"job_parties"."job_id" = any(array(select r from unnest(array(select "permdock".permitted_tenant_ids_by_permission('job.read', true))) t(id) cross join lateral "permdock".permitted_job_rows('job.read', t.id) r))`,
    );
  });

  it("starts the chain at the caller's row through tables.<resource>.user", () => {
    const plain = walkChainSql(ctx, policy, tables, false);
    expect(plain).toContain(
      'create or replace function "permdock".permdock_job_chain()',
    );
    expect(plain).toContain(
      'where t."ownerId" = (select "permdock".permdock_user_id())',
    );
    expect(plain).not.toContain('t."managerId" = (select');
    expect(plain).toContain('on c."managerId" = w.id');
    expect(plain).not.toContain("approval_delegations");
    expect(plain).not.toContain("reporting_");
    expect(plain).not.toContain("accessible_");
  });

  it("walks without a tenant filter when the resource has no root-scope relation", () => {
    const loose = definePolicy(
      definePermissions({
        folder: resource({
          actions: ["read"],
          parent: { field: "parentId", resource: "folder" },
        }),
      }),
      { subject: () => null },
    );
    const sql = walkChainSql(
      { ...ctx, scopes: [] },
      loose,
      { folder: { table: "public.folders", walk: "recursive" } },
      false,
    );
    expect(sql).toContain('select t."id", null, 0, array[t."id"], false');
    expect(sql).not.toContain("= w.tenant");
  });

  it("defaults the start column to the id column", () => {
    const sql = walkChainSql(
      ctx,
      policy,
      { job: { table: "public.users", walk: "recursive" } },
      false,
    );
    expect(sql).toContain(
      'where t."id" = (select "permdock".permdock_user_id())',
    );
  });

  it("guards the path, caps the depth and keeps the start row's tenant", () => {
    const sql = walkChainSql(ctx, policy, tables, false);
    expect(sql).toContain('not c."id" = any (w.path)');
    expect(sql).toContain("w.depth < 32");
    expect(sql).toContain('c."orgId" = w.tenant');
    expect(sql).toContain("where depth >= 1");
  });

  it("seeds each covered delegator's row and returns it", () => {
    const sql = walkChainSql(ctx, policy, tables, true);
    expect(sql).toContain('t."ownerId" = d.delegator');
    expect(sql).toContain('"permdock".approval_delegations');
    expect(sql).toContain("or cover");
  });

  it("walks only the treeValues folder, inside the caller's tenants", () => {
    const sql = treeHelperSql(ctx, policy, tables, {
      "public.jobs": { name: "kept" },
    });
    expect(sql).toContain(
      'create or replace function "permdock".permdock_tree_job()',
    );
    expect(sql).toContain('from "public"."jobs" t');
    expect(sql).toContain(
      'where t."orgId" = any(array(select "permdock".member_tenant_ids()))',
    );
    expect(sql).toContain('join tree w on c."managerId" = w.id');
    expect(sql).not.toContain("name");
    expect(() =>
      treeHelperSql(ctx, policy, tables, { "public.other": {} }),
    ).toThrow(/self-parented folder/u);
    expect(treeHelperSql(ctx, policy, tables, { job: {} })).toContain(
      "permdock_tree_job",
    );
  });

  it("picks the self-parented resource when several resources share the treeValues table", () => {
    const shared = definePermissions({
      file: resource({
        actions: ["read"],
        relations: { org: { field: "orgId", memberOf: "tenant" } },
      }),
      fileNode: resource({
        actions: ["read"],
        parent: { field: "parentId", resource: "fileNode" },
        relations: { org: { field: "orgId", memberOf: "tenant" } },
      }),
      folder: resource({
        actions: ["read"],
        parent: { field: "parentId", resource: "folder" },
        relations: { org: { field: "orgId", memberOf: "tenant" } },
      }),
    });
    const sharedPolicy = definePolicy(shared, { subject: () => null });
    const onNodes = {
      file: { table: "public.file_nodes" },
      fileNode: { table: "public.file_nodes" },
    } as const;
    expect(
      treeHelperSql(ctx, sharedPolicy, onNodes, { "public.file_nodes": {} }),
    ).toContain('"permdock".permdock_tree_file_node()');
    expect(() =>
      treeHelperSql(
        ctx,
        sharedPolicy,
        { ...onNodes, folder: { table: "public.file_nodes" } },
        { "public.file_nodes": {} },
      ),
    ).toThrow(/more than one self-parented resource \(fileNode, folder\)/u);
  });

  it("skips a child table and refuses a follows or walk the policy cannot name", () => {
    expect(
      followPolicies(ctx, policy, {
        child: { tableOf: "job" },
        job: tables.job,
      }).map((item) => item.table),
    ).toStrictEqual([
      "public.job_parties",
      "public.job_parties",
      "public.job_parties",
      "public.job_parties",
    ]);
    expect(
      walkChainSql(ctx, policy, { job: { table: "public.jobs" } }, false),
    ).toBe("");
    expect(() =>
      followPolicies(ctx, policy, {
        ghost: { table: "public.ghosts", follows: { "public.child": "id" } },
      }),
    ).toThrow(/does not declare/u);
    const long = "a".repeat(70);
    expect(() =>
      followPolicies(ctx, policy, {
        job: {
          table: "public.jobs",
          follows: { [`public.${long}`]: "job_id" },
        },
      }),
    ).toThrow(/63 bytes/u);
    expect(() =>
      walkChainSql(
        ctx,
        policy,
        { ghost: { table: "public.ghosts", walk: "recursive" } },
        false,
      ),
    ).toThrow(/self-parented resource/u);
    const loose = definePolicy(
      definePermissions({
        folder: resource({
          actions: ["read"],
          parent: { field: "parentId", resource: "folder" },
        }),
      }),
      { subject: () => null },
    );
    expect(() =>
      treeHelperSql(
        ctx,
        loose,
        { folder: { table: "public.folders", walk: "recursive" } },
        { "public.folders": {} },
      ),
    ).toThrow(/self-parented folder/u);
  });
});
