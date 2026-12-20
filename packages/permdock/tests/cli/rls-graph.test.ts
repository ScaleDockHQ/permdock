import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";
import type { RelatedCondition } from "../../src/conditions/ast.ts";

import {
  closureBackfillSql,
  closureDepths,
  graphPlan,
  graphSql,
} from "../../src/cli/rls/graph.ts";
import { compileConditionSql } from "../../src/cli/sql/conditions.ts";
import { compileWhere } from "../../src/conditions/compile.ts";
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
  doc: resource(z.object({ id, folderId: id, restricted: z.boolean() }), {
    actions: ["read", "update"],
    parent: { field: "folderId", resource: "folder" },
    restricted: "restricted",
  }),
  folder: resource(z.object({ id, parentId: id.nullable() }), {
    actions: ["read"],
    parent: { field: "parentId", resource: "folder" },
    relations: {
      viewer: {
        edge: "folder_viewers",
        object: "folder",
        subject: "member",
        expiresAt: "until",
      },
      editor: { edge: "app.folder_editors" },
    },
    restricted: "hidden",
  }),
});

const policy = definePolicy(permissions, {
  grants: [
    allow(permissions.doc.read, {
      to: relation(permissions.folder, "viewer", {
        through: "parent",
        depth: 8,
      }),
    }),
    allow(permissions.doc.update, {
      to: relation(permissions.folder, "editor", {
        through: "parent",
        depth: 2,
      }),
    }),
    allow(permissions.folder.read, {
      to: relation(permissions.folder, "editor"),
    }),
  ],
  subject: () => null,
});

function context(extra: Partial<RlsSqlContext> = {}): RlsSqlContext {
  const plan = graphPlan(policy);
  return {
    dialect: "supabase",
    scopes: scopeList(policy.scopes),
    tenantClaim: "tenant_id",
    gucPrefix: "app",
    graph: { closures: closureDepths(plan) },
    ...extra,
  };
}

const related = (extra: Partial<RelatedCondition> = {}): RelatedCondition => ({
  op: "related",
  resource: "folder",
  relation: "viewer",
  field: "folderId",
  depth: 8,
  ...extra,
});

describe("a relation whose resource is gone", () => {
  it("skips the relation instead of inventing a node", () => {
    const resources = new Map(policy.resources);
    resources.clear();
    const plan = graphPlan({ ...policy, resources });
    expect([...plan.keys()]).toStrictEqual([]);
  });
});

describe("graph grants in RLS", () => {
  it("plans the relations each resource needs and the deepest walk", () => {
    const plan = graphPlan(policy);
    expect([...plan.keys()]).toStrictEqual(["folder"]);
    expect([...(plan.get("folder")?.relations ?? [])].toSorted()).toStrictEqual(
      ["editor", "viewer"],
    );
    expect(closureDepths(plan)).toStrictEqual({ folder: 8 });
  });

  it("compiles to the closure subquery, a depth bound only below the cap, and the restricted row", () => {
    const ctx = context({ columnTypes: { folderId: "uuid" } });
    expect(compileConditionSql(related(), ctx)).toBe(
      `"folderId" in (select descendant::uuid from "permdock".permdock_closure where resource = 'folder' and ancestor = any (array(select (pdk_g.id)::text from "permdock".permitted_folder_ids('viewer') pdk_g(id))))`,
    );
    expect(
      compileConditionSql(
        related({
          relation: "editor",
          depth: 2,
          parent: true,
          restricted: "restricted",
        }),
        ctx,
      ),
    ).toBe(
      `("folderId" in (select descendant::uuid from "permdock".permdock_closure where resource = 'folder' and depth <= 2 and ancestor = any (array(select (pdk_g.id)::text from "permdock".permitted_folder_ids('editor') pdk_g(id)))) and "restricted" is not true)`,
    );
    expect(
      compileConditionSql(related({ field: "id", depth: 0 }), context()),
    ).toBe(`"id"::uuid in (select "permdock".permitted_folder_ids('viewer'))`);
  });

  it("emits helpers, the closure table and triggers that stop at restricted rows and the depth", () => {
    const sql = graphSql(context(), graphPlan(policy), {
      folder: "app.folders",
    });
    expect(sql).not.toMatch(/service_role/iu);
    expect(sql).toContain(
      'create table if not exists "permdock".permdock_closure',
    );
    expect(sql).toContain(
      'e1."member" = (select "permdock".permdock_user_id())',
    );
    expect(sql).toContain('(e1."until" is null or e1."until" > now())');
    expect(sql).toContain('from "app"."folder_editors" e1');
    expect(sql).toContain('from "public"."folder_viewers" e1');
    expect(sql).toContain('coalesce(p."hidden", false)');
    expect(sql).toContain("walk.depth < 8");
    expect(sql).toContain('after update on "app"."folders"');
    expect(sql).toContain(
      "referencing old table as old_rows new table as new_rows",
    );
    expect(sql).toContain("is its own ancestor");
    expect(sql).toContain(
      `using (resource = 'folder' and ancestor in (select (g.id)::text from "permdock".permitted_folder_ids(null) g(id)))`,
    );
    expect(sql).toContain(
      'on "permdock".permdock_closure (resource, ancestor, depth) include (descendant);',
    );
    expect(sql).toContain(
      'revoke execute on function "permdock".permdock_closure_folder(text[]) from public, anon, authenticated;',
    );
    expect(sql).not.toContain(
      'select "permdock".permdock_closure_folder(array(select t."id"::text from "app"."folders" t))',
    );
    const plan = graphPlan(policy);
    expect(
      closureBackfillSql(context(), plan, { folder: "app.folders" }),
    ).toContain(
      'select "permdock".permdock_closure_folder(array(select t."id"::text from "app"."folders" t));',
    );
    expect(
      closureBackfillSql(context({ seeds: "view" }), plan, {
        folder: "app.folders",
      }),
    ).toBe("");
  });

  it("refuses a graph resource named like a scope", () => {
    const clash = definePermissions({
      team: resource({
        actions: ["read"],
        parent: { field: "parentId", resource: "team" },
        relations: { lead: { edge: "team_leads" } },
      }),
    });
    const clashing = definePolicy(clash, {
      grants: [
        allow(clash.team.read, {
          to: relation(clash.team, "lead", { through: "parent" }),
        }),
      ],
      subject: () => null,
    });
    const plan = graphPlan(clashing);
    expect(() =>
      graphSql(
        {
          dialect: "supabase",
          scopes: scopeList(clashing.scopes),
          tenantClaim: "tenant_id",
          gucPrefix: "app",
        },
        plan,
        undefined,
      ),
    ).toThrow(/PD032/u);
    expect(closureDepths(plan)).toStrictEqual({ team: 16 });
  });

  it("names the helpers, links and closure objects of a camelCase resource in snake_case", () => {
    const camel = definePermissions({
      chatThread: resource({
        actions: ["read"],
        parent: { field: "parentId", resource: "chatThread" },
        links: { ownerTeam: { field: "teamId", resource: "chatTeam" } },
        relations: { member: { edge: "chat_thread_members" } },
      }),
      chatTeam: resource({
        actions: ["read"],
        relations: { lead: { principal: "leadId" } },
      }),
      chatMessage: resource({
        actions: ["read"],
        links: { thread: { field: "threadId", resource: "chatThread" } },
      }),
    });
    const camelPolicy = definePolicy(camel, {
      grants: [
        allow(camel.chatThread.read, {
          to: relation(camel.chatThread, "member", { through: "parent" }),
        }),
        allow(camel.chatMessage.read, {
          to: relation(camel.chatTeam, "lead", {
            through: ["thread", "ownerTeam"],
          }),
        }),
      ],
      subject: () => null,
    });
    const plan = graphPlan(camelPolicy);
    const sql = graphSql(
      {
        dialect: "supabase",
        scopes: scopeList(camelPolicy.scopes),
        tenantClaim: "tenant_id",
        gucPrefix: "app",
      },
      plan,
      undefined,
    );
    expect(sql).toContain(
      '"permdock".permitted_chat_thread_ids(p_relation text)',
    );
    expect(sql).toContain(
      '"permdock".permitted_chat_team_ids(p_relation text)',
    );
    expect(sql).toContain(
      '"permdock".permdock_link_chat_thread_owner_team(p_ids uuid[])',
    );
    expect(sql).toContain(
      '"permdock".permdock_closure_chat_thread(p_ids text[])',
    );
    expect(sql).toContain("using (resource = 'chatThread'");
    expect(sql).not.toMatch(
      /permitted_chatThread|permdock_closure_chatThread/u,
    );
  });

  it("compares uuid ids in the closure refresh without casting the column", () => {
    const plan = graphPlan(policy);
    const sql = graphSql(
      {
        dialect: "supabase",
        scopes: scopeList(policy.scopes),
        tenantClaim: "tenant_id",
        gucPrefix: "app",
        idTypes: { "*": "uuid" },
      },
      plan,
      undefined,
    );
    expect(sql).toContain("p_ids text[]");
    expect(sql).toMatch(/where t\."id" = any\(p_ids::uuid\[\]\)/u);
    expect(sql).toMatch(/t\."parentId" = any\(p_ids::uuid\[\]\)/u);
    expect(sql).not.toMatch(/t\."(id|parentId)"::text = any/u);
  });

  it("refuses two resources that share a snake_case SQL name", () => {
    const twins = definePermissions({
      chatThread: resource({
        actions: ["read"],
        relations: { member: { edge: "a_members" } },
      }),
      chat_thread: resource({
        actions: ["read"],
        relations: { member: { edge: "b_members" } },
      }),
    });
    const twinPolicy = definePolicy(twins, {
      grants: [
        allow(twins.chatThread.read, {
          to: relation(twins.chatThread, "member"),
        }),
        allow(twins.chat_thread.read, {
          to: relation(twins.chat_thread, "member"),
        }),
      ],
      subject: () => null,
    });
    expect(() =>
      graphSql(
        {
          dialect: "supabase",
          scopes: scopeList(twinPolicy.scopes),
          tenantClaim: "tenant_id",
          gucPrefix: "app",
        },
        graphPlan(twinPolicy),
        undefined,
      ),
    ).toThrow(/both name the SQL helper permitted_chat_thread_ids/u);
  });

  it("is refused by toWhere compilers without a relations mapping", () => {
    expect(() => compileWhere(related())).toThrow(/related/u);
  });

  it("plans groups, includes and link hops, and emits a helper per link", () => {
    const graph = definePermissions({
      squad: resource({
        actions: ["read"],
        relations: {
          member: {
            edge: "team_members",
            groups: { column: "kind", resources: { squad: "member" } },
          },
          lead: { principal: "leadId" },
        },
      }),
      folder: resource({
        actions: ["read"],
        parent: { field: "parentId", resource: "folder" },
        links: { squad: { field: "squadId", resource: "squad" } },
        relations: {
          editor: {
            edge: "folder_members",
            match: { role: "editor" },
            groups: { column: "kind", resources: { squad: "member" } },
          },
          viewer: {
            edge: "folder_members",
            match: { role: "viewer" },
            includes: ["editor"],
          },
        },
      }),
      doc: resource({
        actions: ["read", "review"],
        links: { folder: { field: "folderId", resource: "folder" } },
        parent: { field: "folderId", resource: "folder" },
      }),
    });
    const graphed = definePolicy(graph, {
      grants: [
        allow(graph.doc.read, {
          to: relation(graph.folder, "viewer", { through: "parent", depth: 4 }),
        }),
        allow(graph.doc.review, {
          to: relation(graph.squad, "lead", { through: ["folder", "squad"] }),
        }),
      ],
      subject: () => null,
    });
    const plan = graphPlan(graphed);
    expect([...(plan.get("squad")?.relations ?? [])].toSorted()).toStrictEqual([
      "lead",
      "member",
    ]);
    expect([...(plan.get("folder")?.links ?? [])]).toStrictEqual(["squad"]);
    const ctx: RlsSqlContext = {
      dialect: "supabase",
      scopes: scopeList(graphed.scopes),
      tenantClaim: "tenant_id",
      gucPrefix: "app",
      graph: { closures: closureDepths(plan), resources: graphed.resources },
    };
    const sql = graphSql(ctx, plan, undefined);
    expect(sql).toContain(
      `e1."role" = 'editor') a\n  where (p_relation is null or p_relation = 'viewer')`,
    );
    expect(sql).toContain(`e1."role" = 'viewer'`);
    expect(sql).toContain(`"permdock".permitted_squad_ids('member')`);
    expect(sql).toContain("with recursive g");
    expect(sql).toContain(
      '"permdock".permdock_link_folder_squad(p_ids uuid[])',
    );
    expect(
      compileConditionSql(
        {
          op: "related",
          resource: "squad",
          relation: "lead",
          field: "folderId",
          depth: 0,
          hops: [
            { link: "folder", resource: "folder" },
            { link: "squad", resource: "squad" },
          ],
        },
        ctx,
      ),
    ).toBe(
      `coalesce("folderId" in (select "permdock".permdock_link_folder_squad(array(select "permdock".permitted_squad_ids('lead')))), false)`,
    );
  });
});

describe("graph helpers and suspension", () => {
  it("holds no relation for a suspended user", () => {
    const plan = graphPlan(policy);
    const sql = graphSql(
      context({
        suspension: {
          users: { table: "profiles", id: "id", disabledAt: "disabled_at" },
        },
      }),
      plan,
      undefined,
    );
    const helper = sql.slice(sql.indexOf("permitted_folder_ids(p_relation"));
    const arms = helper.slice(
      0,
      helper.indexOf("$$;", helper.indexOf("as $$")),
    );
    const where = arms
      .split("\n")
      .filter((line) => line.includes("where (p_relation"));
    expect(where.length).toBeGreaterThan(0);
    for (const line of where) {
      expect(line).toContain(
        `coalesce((select "permdock".permdock_user_id()) in (select s."id" from "public"."profiles" s where s."disabled_at" is null), false)`,
      );
    }
    expect(graphSql(context(), plan, undefined)).not.toContain("profiles");
  });

  it("emits a covering ancestor index and casts the rhs instead of the indexed column", () => {
    const plan = graphPlan(policy);
    const sql = graphSql(context(), plan, undefined);
    expect(sql).toContain(
      'on "permdock".permdock_closure (resource, ancestor, depth) include (descendant)',
    );
    expect(sql).not.toMatch(/\bancestor::uuid\b/u);
    expect(
      compileConditionSql(
        {
          op: "related",
          resource: "folder",
          relation: "viewer",
          field: "folderId",
          depth: 4,
        },
        context(),
      ),
    ).toContain("ancestor = any (");
  });
});
