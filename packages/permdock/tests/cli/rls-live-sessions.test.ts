import { readFileSync } from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";
import type { PermDockConfig } from "../../src/cli/types.ts";

import { betterSupabaseDefaults } from "../../src/cli/project/better-supabase.ts";
import { approvalPoliciesSql } from "../../src/cli/rls/approval-policies.ts";
import { approvalDelegationsSql } from "../../src/cli/rls/approvals.ts";
import { liveSessionPolicySql } from "../../src/cli/sql/subject.ts";
import { policyProject, removeProjects } from "./doctor-kit.ts";
import { rlsGenerate } from "./rls-call.ts";

const ctx: RlsSqlContext = {
  dialect: "supabase",
  scopes: [{ name: "tenant" }],
  tenantClaim: "tenant_id",
  gucPrefix: "app",
};

const BSB_CHECK = "(select better_supabase.session_active())";
const PERMDOCK_CHECK = '(select "permdock".permdock_session_live())';

function restrictive(sql: string, name: string): string | undefined {
  return new RegExp(`create policy "${name}_live_session"[^;]*;`, "u").exec(
    sql,
  )?.[0];
}

describe("rls.liveSessions", () => {
  afterAll(removeProjects);

  it("writes no session policy while it is off", () => {
    expect(approvalDelegationsSql(ctx)).not.toContain("_live_session");
    expect(
      approvalPoliciesSql(ctx, { manage: "approvalPolicy.manage" }),
    ).not.toContain("_live_session");
    expect(liveSessionPolicySql(ctx, '"permdock".t', "t")).toBe("");
  });

  it("adds a restrictive policy for every command on approval_delegations", () => {
    const sql = approvalDelegationsSql({
      ...ctx,
      liveSessions: "better-supabase",
    });
    const policy = restrictive(sql, "approval_delegations");
    expect(policy).toBe(
      `create policy "approval_delegations_live_session" on "permdock".approval_delegations
  as restrictive for all to authenticated
  using (${BSB_CHECK})
  with check (${BSB_CHECK});`,
    );
    expect(sql).toContain(
      'drop policy if exists "approval_delegations_live_session" on "permdock".approval_delegations;',
    );
  });

  it("adds the policy to approval_policies, with permdock_session_live for 'permdock'", () => {
    const sql = approvalPoliciesSql(
      { ...ctx, liveSessions: "permdock" },
      { manage: "approvalPolicy.manage" },
    );
    const policy = restrictive(sql, "approval_policies");
    expect(policy).toContain("as restrictive for all to authenticated");
    expect(policy).toContain(`using (${PERMDOCK_CHECK})`);
    expect(policy).toContain(`with check (${PERMDOCK_CHECK})`);
  });

  describe("rls generate", () => {
    const POLICY = `  roles: [role('member', [allow(permissions.post.read)], { on: 'tenant' })],
  scopes: { tenant: { key: 'orgId' } },`;

    function generate(
      rls: Readonly<Record<string, unknown>>,
    ): Promise<{
      readonly code: number;
      readonly sql: string;
      readonly out: string;
    }> {
      const cwd = policyProject(
        { policy: POLICY },
        {
          "permdock.config.ts": `export default ${JSON.stringify({
            permissions: "./src/permissions.ts",
            policy: "./src/policy.ts",
            betterSupabase: { enabled: false },
            rls: {
              scopeTypes: { tenant: "text" },
              tables: { post: "posts" },
              approvals: { delegations: true },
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

    it("writes the better-supabase check on the covers table", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        liveSessions: "better-supabase",
      });
      expect(code).toBe(0);
      expect(restrictive(sql, "approval_delegations")).toContain(BSB_CHECK);
      expect(sql).not.toContain("permdock_session_live");
    });

    it("writes permdock_session_live with 'permdock'", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        liveSessions: "permdock",
      });
      expect(code).toBe(0);
      expect(sql).toContain(
        'create or replace function "permdock".permdock_session_live()',
      );
      expect(restrictive(sql, "approval_delegations")).toContain(
        PERMDOCK_CHECK,
      );
    });

    it("writes no session policy with false", async () => {
      const { code, sql } = await generate({
        dialect: "supabase",
        liveSessions: false,
      });
      expect(code).toBe(0);
      expect(sql).toContain("approval_delegations");
      expect(sql).not.toContain("_live_session");
    });

    it("refuses an unknown value", async () => {
      const { code, out } = await generate({
        dialect: "supabase",
        liveSessions: "auth",
      });
      expect(code).not.toBe(0);
      expect(out).toContain(
        "rls.liveSessions must be 'better-supabase', 'permdock' or false",
      );
    });

    it("refuses a dialect without Supabase Auth sessions", async () => {
      const { code, out } = await generate({
        dialect: "neon",
        liveSessions: "better-supabase",
      });
      expect(code).not.toBe(0);
      expect(out).toContain(
        "rls.liveSessions reads Supabase Auth sessions, which only the supabase dialect has (got neon)",
      );
    });
  });

  describe("default from the better-supabase config", () => {
    const config: PermDockConfig = { rls: { dialect: "supabase" } };

    it("is 'better-supabase' when the config declares the sessions block", () => {
      expect(
        betterSupabaseDefaults(config, {
          blocks: [{ block: "search" }, { block: "sessions", options: {} }],
        }).rls?.liveSessions,
      ).toBe("better-supabase");
      expect(
        betterSupabaseDefaults(config, { blocks: { sessions: {} } }).rls
          ?.liveSessions,
      ).toBe("better-supabase");
    });

    it("stays off without the sessions block, a config or the supabase dialect", () => {
      expect(
        betterSupabaseDefaults(config, { blocks: [{ block: "search" }] }).rls
          ?.liveSessions,
      ).toBeUndefined();
      expect(
        betterSupabaseDefaults(config, undefined, true).rls?.liveSessions,
      ).toBeUndefined();
      expect(
        betterSupabaseDefaults(
          { rls: { dialect: "neon" } },
          { blocks: { sessions: {} } },
        ).rls?.liveSessions,
      ).toBeUndefined();
      expect(
        betterSupabaseDefaults({}, { blocks: { sessions: {} } }).rls,
      ).toBeUndefined();
    });

    it("keeps a configured value", () => {
      expect(
        betterSupabaseDefaults(
          { rls: { dialect: "supabase", liveSessions: false } },
          { blocks: { sessions: {} } },
        ).rls?.liveSessions,
      ).toBe(false);
    });
  });
});
