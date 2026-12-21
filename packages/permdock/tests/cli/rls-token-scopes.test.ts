import { readFileSync } from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import { policyProject, removeProjects } from "./doctor-kit.ts";
import { rlsGenerate } from "./rls-call.ts";

describe("rls token scopes", () => {
  afterAll(removeProjects);

  const POLICY = `  roles: [
    role('member', [allow([permissions.post.read, permissions.post.update])], { on: 'tenant' }),
    role('admin', [allow(permissions.post.delete)]),
  ],
  grants: [
    allow(permissions.note.read, { to: authenticated() }),
    deny(permissions.post.update, { to: authenticated(), where: { title: 'locked' } }),
  ],
  oauthScopes: { 'posts:write': [permissions.post.read, permissions.post.update] },
  scopes: { tenant: { key: 'orgId' } },`;

  const DELEGATED = `${POLICY}
  delegations: [
    { from: authenticated(), to: 'oauth-client', permissions: [permissions.post.read] },
    { from: authenticated(), to: { kind: 'oauth-client', id: 'docs' }, permissions: [permissions.note.read] },
    { from: authenticated(), to: 'oauth-client', permissions: [permissions.post.delete], validUntil: '2099-01-01T00:00:00Z' },
    { from: authenticated(), to: 'agent', permissions: [permissions.post.update] },
  ],`;

  function generate(
    rls: Readonly<Record<string, unknown>>,
    policy = POLICY,
  ): Promise<{
    readonly code: number;
    readonly sql: string;
    readonly out: string;
  }> {
    const cwd = policyProject(
      { policy },
      {
        "permdock.config.ts": `export default ${JSON.stringify({
          permissions: "./src/permissions.ts",
          policy: "./src/policy.ts",
          rls: {
            scopeTypes: { tenant: "text" },
            tables: { post: "posts", note: "notes" },
            ...rls,
          },
        })};\n`,
      },
    );
    return rlsGenerate(["--out", "rls.sql"], { cwd }).then((result) => ({
      code: result.code,
      out: result.stdout + result.stderr,
      sql:
        result.code === 0
          ? readFileSync(path.join(cwd, "rls.sql"), "utf8")
          : "",
    }));
  }

  describe("rls generate with rls.tokenScopes", () => {
    it("writes the helper with the scope map and caps every helper and helper-free allow", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        tokenScopes: true,
      });
      expect(code).toBe(0);
      expect(sql).toContain(
        'create or replace function "permdock".permdock_token_scope_allows(p_grant text)\nreturns boolean\nlanguage plpgsql',
      );
      expect(sql).toContain(
        'create or replace function "permdock".permdock_token_scope_map()\nreturns jsonb\nlanguage sql\nimmutable',
      );
      expect(sql).toContain(
        'revoke execute on function "permdock".permdock_token_scope_map() from public, anon, authenticated;',
      );
      expect(sql).toContain(
        `coalesce("permdock".permdock_token_scope_map() -> s.scope, '[]'::jsonb)`,
      );
      expect(sql).toContain(`"posts:write":["post.read","post.update"]`);
      expect(sql).toContain(`"post:delete":["post.delete"]`);
      expect(sql).toContain(
        `when coalesce(((select auth.jwt()) ->> 'client_id'), '') = ''`,
      );
      expect(sql).toContain(`->> 'kind' in ('support', 'impersonation')`);
      expect(sql).toContain(
        `select "permdock".permdock_token_scope_allows(p_grant) and ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb)) and coalesce((`,
      );
      expect(sql).toContain(
        `  ) ids(id)\n  where (select "permdock".permdock_token_scope_allows(p_grant))`,
      );
      expect(sql).toContain(
        `(select "permdock".permdock_token_scope_allows('note.read'))`,
      );
      expect(sql).not.toContain(`permdock_token_scope_allows('post.update')`);
      expect(sql).toContain(
        'grant execute on function "permdock".permdock_token_scope_allows(text) to authenticated;',
      );
    });

    it("chains with the API-key ceiling", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        tokenScopes: true,
        apiKeys: true,
      });
      expect(code).toBe(0);
      expect(sql).toContain(
        `select "permdock".permdock_api_key_allows(p_grant) and "permdock".permdock_token_scope_allows(p_grant) and nullif(`,
      );
      expect(sql.replaceAll(/\s+/gu, " ")).toContain(
        `(select "permdock".permdock_api_key_allows('note.read')) and (select "permdock".permdock_token_scope_allows('note.read'))`,
      );
    });

    it("lets anon execute the helper with rls.anonExecute", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        tokenScopes: true,
        anonExecute: true,
      });
      expect(code).toBe(0);
      expect(sql).toContain(
        `grant execute on function "permdock".permdock_token_scope_allows(text) to anon, authenticated;`,
      );
    });

    it("reads the scope claim as text on the GUC dialect", async () => {
      const { code, sql } = await generate({
        dialect: "guc",
        authorize: "jwt",
        tokenScopes: true,
      });
      expect(code).toBe(0);
      expect(sql).toContain(
        `regexp_split_to_table(btrim(coalesce((select current_setting('app.scope', true)), '')), '\\s+') s(scope)`,
      );
    });

    it("does not narrow the _for helpers, which name their user", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        authorize: "database",
        tenants: "all",
        tokenScopes: true,
        memberships: {
          scopes: {
            tenant: {
              table: "tenant_members",
              user: "user_id",
              role: "role",
              columns: { tenant: "tenant_id" },
            },
          },
        },
      });
      expect(code).toBe(0);
      const forHelper = sql.slice(
        sql.indexOf("permitted_tenant_ids_for("),
        sql.indexOf("$$;", sql.indexOf("permitted_tenant_ids_for(")),
      );
      expect(forHelper).not.toContain("permdock_token_scope_allows");
    });

    it("leaves the helpers as they were with rls.tokenScopes off", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        tokenScopes: false,
      });
      expect(code).toBe(0);
      expect(sql).not.toContain("permdock_token_scope_allows");
    });

    it("caps an OAuth client token at the delegations Postgres can decide", async () => {
      const { code, sql } = await generate(
        { dialect: "supabase", tokenScopes: { delegations: true } },
        DELEGATED,
      );
      expect(code).toBe(0);
      expect(sql).toContain(
        'create or replace function "permdock".permdock_token_delegation_map()\nreturns jsonb\nlanguage sql\nimmutable',
      );
      expect(sql).toContain(
        'revoke execute on function "permdock".permdock_token_delegation_map() from public, anon, authenticated;',
      );
      expect(sql).toContain(
        `'{"all":["post.read"],"clients":{"docs":["note.read"]}}'::jsonb`,
      );
      expect(sql).toContain(
        `|| coalesce("permdock".permdock_token_delegation_map() -> 'clients' -> ((select auth.jwt()) ->> 'client_id'), '[]'::jsonb))`,
      );
      expect(sql).toContain(
        `s.scope <> all (array['openid', 'profile', 'email', 'address', 'phone', 'offline_access'])`,
      );
    });

    it("keeps delegations out of SQL unless asked", async () => {
      const { code, sql } = await generate(
        { dialect: "supabase", tokenScopes: true },
        DELEGATED,
      );
      expect(code).toBe(0);
      expect(sql).toContain("permdock_token_scope_allows");
      expect(sql).not.toContain("permdock_token_delegation_map");
    });

    it("lets an OAuth client use only the policy's coarse scopes by default", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        tokenScopes: true,
      });
      expect(code).toBe(0);
      expect(sql).toContain(
        'create or replace function "permdock".permdock_token_client_scopes()\nreturns jsonb\nlanguage sql\nimmutable',
      );
      expect(sql).toContain(
        'revoke execute on function "permdock".permdock_token_client_scopes() from public, anon, authenticated;',
      );
      expect(sql).toContain(`'{"*":["posts:write"]}'::jsonb`);
      expect(sql).toContain(
        `coalesce(coalesce("permdock".permdock_token_client_scopes() -> ((select auth.jwt()) ->> 'client_id'), "permdock".permdock_token_client_scopes() -> '*'), '[]'::jsonb) ? s.scope`,
      );
      const covered = sql.slice(
        sql.indexOf("else exists ("),
        sql.indexOf("end\n  );", sql.indexOf("else exists (")),
      );
      expect(covered).toContain("permdock_token_client_scopes()");
      expect(covered.indexOf("permdock_token_client_scopes()")).toBeLessThan(
        covered.indexOf("permdock_token_scope_map()"),
      );
    });

    it("writes rls.tokenScopes.clients with '*' defaulting to the coarse scopes", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        tokenScopes: {
          clients: { cli: true, docs: ["post:read", "openid", "post:read"] },
        },
      });
      expect(code).toBe(0);
      expect(sql).toContain(
        `'{"*":["posts:write"],"cli":true,"docs":["openid","post:read"]}'::jsonb`,
      );
    });

    it("lets '*' be configured", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        tokenScopes: { clients: { "*": true } },
      });
      expect(code).toBe(0);
      expect(sql).toContain(`'{"*":true}'::jsonb`);
    });

    it("decides identity-only on the raw scopes and filters by client only where it grants", async () => {
      const { code, sql } = await generate(
        { dialect: "supabase", tokenScopes: { delegations: true } },
        DELEGATED,
      );
      expect(code).toBe(0);
      const start = sql.indexOf("and (not exists (");
      const identityOnly = sql.slice(start, sql.indexOf("or exists (", start));
      expect(identityOnly).toContain(
        "s.scope <> all (array['openid', 'profile', 'email', 'address', 'phone', 'offline_access'])",
      );
      expect(identityOnly).not.toContain("permdock_token_client_scopes()");
      const covered = sql.slice(
        sql.indexOf("or exists (", start),
        sql.indexOf("else exists (", start),
      );
      expect(covered).toContain("permdock_token_client_scopes()");
      expect(covered.indexOf("permdock_token_client_scopes()")).toBeLessThan(
        covered.indexOf("permdock_token_scope_map()"),
      );
    });

    it("refuses a client scope that reaches no permission", async () => {
      const { code, out } = await generate({
        dialect: "supabase",
        tokenScopes: { clients: { docs: ["post:raed"] } },
      });
      expect(code).not.toBe(0);
      expect(out).toContain(
        "rls.tokenScopes.clients['docs'] lists 'post:raed', which is no identity scope and reaches no permission",
      );
    });

    it("refuses a client entry that is neither true nor a list of scopes", async () => {
      const { code, out } = await generate({
        dialect: "supabase",
        tokenScopes: { clients: { docs: "post:read" } },
      });
      expect(code).not.toBe(0);
      expect(out).toContain("rls.tokenScopes must be true, false or");
    });

    it("refuses a value that is not a boolean", async () => {
      const { code, out } = await generate({
        dialect: "supabase",
        tokenScopes: "yes",
      });
      expect(code).not.toBe(0);
      expect(out).toContain(
        "rls.tokenScopes must be a boolean or an object, not a string",
      );
    });

    it("compiles named oauth-client delegations via rls.tokenScopes.clientNames and fails closed on unmapped or ambiguous ids", async () => {
      const NAMED_DELEGATED = `${POLICY}
  delegations: [
    { from: authenticated(), to: { kind: 'oauth-client', client: 'cli' }, permissions: [permissions.post.read, permissions.note.read] },
    { from: authenticated(), to: { kind: 'oauth-client', client: 'mcp' }, permissions: [permissions.post.update] },
    { from: authenticated(), to: { kind: 'oauth-client', client: 'unset' }, permissions: [permissions.post.delete] },
  ],`;

      const { code, sql } = await generate(
        {
          dialect: "supabase",
          tokenScopes: {
            delegations: true,
            clientNames: {
              cli: ["cli-prod", "cli-local", "shared-id"],
              mcp: ["mcp-id", "shared-id"],
              unset: "",
            },
          },
        },
        NAMED_DELEGATED,
      );
      expect(code).toBe(0);
      expect(sql).toContain(
        `'{"clients":{"cli-local":["note.read","post.read"],"cli-prod":["note.read","post.read"],"mcp-id":["post.update"]}}'::jsonb`,
      );
      const delegationMap = sql.slice(
        sql.indexOf("permdock_token_delegation_map()"),
        sql.indexOf("$$;", sql.indexOf("permdock_token_delegation_map()")),
      );
      expect(delegationMap).not.toContain("shared-id");
      expect(delegationMap).not.toContain("post.delete");
    });

    it("omits named oauth-client delegations when clientNames is not configured", async () => {
      const NAMED_ONLY = `${POLICY}
  delegations: [
    { from: authenticated(), to: { kind: 'oauth-client', client: 'cli' }, permissions: [permissions.post.read] },
  ],`;
      const { code, sql } = await generate(
        { dialect: "supabase", tokenScopes: { delegations: true } },
        NAMED_ONLY,
      );
      expect(code).toBe(0);
      expect(sql).toContain(`'{"clients":{}}'::jsonb`);
    });

    it("refuses invalid rls.tokenScopes.clientNames entries", async () => {
      const { code, out } = await generate({
        dialect: "supabase",
        tokenScopes: { delegations: true, clientNames: { cli: 123 } },
      });
      expect(code).not.toBe(0);
      expect(out).toContain("rls.tokenScopes must be true, false or");
    });
  });
});
