import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../../src/cli/sql/context.ts";

import {
  indexCoversTarget,
  indexesSql,
  indexTargets,
  pruneIndexTargets,
} from "../../../src/cli/rls/indexes.ts";
import { scopeList } from "../../../src/core/scopes.ts";
import {
  definePermissions,
  definePolicy,
  resource,
} from "../../../src/index.ts";
import {
  junctionMembershipSource,
  tableMembershipSource,
} from "../../../src/supabase/sources.ts";

const scopes = scopeList(
  definePolicy(definePermissions({ doc: resource({ actions: ["read"] }) }), {
    scopes: {
      workspace: { key: "workspace_id" },
      team: { key: "team_id", within: "workspace" },
    },
    subject: () => null,
  }).scopes,
);

const BASE_CTX: RlsSqlContext = {
  dialect: "supabase",
  scopes,
  tenantClaim: "workspace_id",
  gucPrefix: "app",
};

describe("indexTargets candidate deduplication and covering shapes", () => {
  it("does not let a single-column source lookup overwrite a composite partial covering index", () => {
    const customSource = {
      ...junctionMembershipSource({
        table: "public.members",
        scope: "workspace",
        user: "user_id",
        id: "workspace_id",
        roles: "role",
      }),
    };
    const { stream: _dropped, ...sqlWithoutStream } = customSource.sql;
    const withoutStream = { ...customSource, sql: sqlWithoutStream };
    const ctx: RlsSqlContext = {
      ...BASE_CTX,
      memberships: {
        scopes: {
          workspace: {
            table: "public.members",
            user: "user_id",
            role: "role",
            disabledAt: "disabled_at",
            columns: { workspace: "workspace_id" },
          },
        },
      },
      sources: [withoutStream],
    };

    const targets = indexTargets(ctx, []);
    expect(targets).toStrictEqual([
      { table: "public.members", columns: ["user_id"] },
      {
        table: "public.members",
        columns: ["user_id", "workspace_id"],
        include: ["role"],
        where: '"disabled_at" is null',
      },
    ]);
  });

  it("keeps distinct composite indexes that share a leading column", () => {
    const ctx: RlsSqlContext = {
      ...BASE_CTX,
      memberships: {
        scopes: {
          workspace: {
            table: "public.members",
            user: "user_id",
            role: "role",
            columns: { workspace: "workspace_id" },
          },
          team: {
            table: "public.members",
            user: "user_id",
            role: "role",
            columns: { workspace: "workspace_id", team: "team_id" },
          },
        },
      },
    };

    const targets = indexTargets(ctx, []);
    expect(targets).toStrictEqual([
      {
        table: "public.members",
        columns: ["user_id", "team_id"],
        include: ["role"],
      },
      {
        table: "public.members",
        columns: ["user_id", "workspace_id"],
        include: ["role"],
      },
    ]);
  });

  it("subsumes a plain single-column candidate when an unfiltered composite covering index serves it", () => {
    const ctx: RlsSqlContext = {
      ...BASE_CTX,
      memberships: {
        scopes: {
          workspace: {
            table: "public.members",
            user: "user_id",
            role: "role",
            columns: { workspace: "workspace_id" },
          },
        },
      },
    };

    const targets = indexTargets(ctx, [
      { table: "public.members", column: "user_id" },
    ]);
    expect(targets).toStrictEqual([
      {
        table: "public.members",
        columns: ["user_id", "workspace_id"],
        include: ["role"],
      },
    ]);
  });

  it("derives covering composite index candidates from tableMembershipSource, junctionMembershipSource and hookTeams", () => {
    const tableSource = tableMembershipSource({
      table: "public.memberships",
      columns: {
        user: "member_id",
        scope: "scope_kind",
        id: "scope_key",
        role: "role_key",
        disabledAt: "revoked_at",
      },
    });
    const junctionSource = junctionMembershipSource({
      table: "public.team_members",
      scope: "team",
      user: "user_id",
      id: "team_id",
      roles: "team_role",
      disabledAt: "disabled_at",
    });

    const targets = indexTargets(
      {
        ...BASE_CTX,
        sources: [tableSource],
        memberSources: [junctionSource],
        hookTeams: {
          table: "public.hook_teams",
          user: "uid",
          team: "tid",
          disabledAt: "ended_at",
        },
      },
      [],
    );

    expect(targets).toStrictEqual([
      {
        table: "public.hook_teams",
        columns: ["uid", "tid"],
        where: '"ended_at" is null',
      },
      {
        table: "public.memberships",
        columns: ["member_id", "scope_kind", "scope_key"],
        include: ["role_key"],
        where: '"revoked_at" is null',
      },
      {
        table: "public.team_members",
        columns: ["user_id", "team_id"],
        include: ["team_role"],
        where: '"disabled_at" is null',
      },
    ]);
    expect(indexesSql(targets)).toContain(
      'on "public"."memberships" ("member_id", "scope_kind", "scope_key") include ("role_key") where "revoked_at" is null;',
    );
  });
});

describe("pruneIndexTargets predicate, include and key-order comparison", () => {
  const coveringPartial = {
    table: "public.members",
    columns: ["user_id", "workspace_id"],
    include: ["role"],
    where: '"disabled_at" is null',
  };

  it("does not prune when key order, predicate or included columns differ", () => {
    const { targets, warnings } = pruneIndexTargets([coveringPartial], {
      columns: {
        "public.members": ["user_id", "workspace_id", "role", "disabled_at"],
      },
      indexes: {
        "public.members": [
          // Wrong key order
          {
            columns: ["workspace_id", "user_id"],
            include: ["role"],
            where: '"disabled_at" is null',
          },
          // Missing included column
          {
            columns: ["user_id", "workspace_id"],
            where: '"disabled_at" is null',
          },
          // Missing predicate (unfiltered)
          { columns: ["user_id", "workspace_id"], include: ["role"] },
          // Different predicate
          {
            columns: ["user_id", "workspace_id"],
            include: ["role"],
            where: '"deleted_at" is null',
          },
        ],
      },
    });
    expect(warnings).toStrictEqual([]);
    expect(targets).toStrictEqual([coveringPartial]);
  });

  it("prunes when ordered key prefix, predicate and included columns are satisfied", () => {
    expect(
      indexCoversTarget(
        {
          columns: ["user_id", "workspace_id", "role"],
          where: '  "disabled_at"   IS NULL ',
        },
        coveringPartial,
      ),
    ).toBe(true);

    const { targets, warnings } = pruneIndexTargets([coveringPartial], {
      columns: {
        "public.members": ["user_id", "workspace_id", "role", "disabled_at"],
      },
      indexes: {
        "public.members": [
          {
            columns: ["user_id", "workspace_id"],
            include: ["role", "created_at"],
            where: '"disabled_at" is null',
          },
        ],
      },
    });
    expect(warnings).toStrictEqual([]);
    expect(targets).toStrictEqual([]);
  });

  it("warns and drops a target when an included column is absent from the table", () => {
    const { targets, warnings } = pruneIndexTargets([coveringPartial], {
      columns: { "public.members": ["user_id", "workspace_id", "disabled_at"] },
      indexes: {},
    });
    expect(targets).toStrictEqual([]);
    expect(warnings).toStrictEqual([
      "no index suggested on public.members (user_id, workspace_id): the table has no column role",
    ]);
  });
});
