import path from "node:path";
import { describe, expect, it } from "vitest";

import type { PermDockConfig } from "../../src/cli/types.ts";

import { runRlsGenerate } from "../../src/cli/rls/generate.ts";

const MINI = path.join(import.meta.dirname, "fixtures/mini-app/src/policy.ts");
const io = { stdout: () => undefined, stderr: () => undefined };

function config(
  rls: PermDockConfig["rls"],
  hook?: NonNullable<PermDockConfig["supabase"]>["hook"],
): PermDockConfig {
  return {
    policy: MINI,
    rls: {
      memberships: {
        scopes: {
          tenant: {
            table: "public.organization_members",
            columns: { tenant: "org_id" },
            user: "user_id",
            role: "role",
          },
        },
      },
      actions: { archive: "none", publish: "none" },
      memo: "permdock",
      ...rls,
    },
    ...(hook === undefined ? {} : { supabase: { hook } }),
  };
}

function generate(input: PermDockConfig) {
  return runRlsGenerate({
    cwd: import.meta.dirname,
    target: "sql",
    dialect: "supabase",
    authorize: "database",
    rbac: false,
    check: false,
    skipClosures: false,
    inlineFunctions: false,
    io,
    write: false,
    config: input,
  });
}

function helper(sql: string, name: string): string {
  const start = sql.indexOf(`create or replace function "permdock".${name}(`);
  expect(start).toBeGreaterThanOrEqual(0);
  return sql.slice(start, sql.indexOf("\n$$;", start));
}

describe("rls.memoLifetime", () => {
  it("keys the memo by the statement start by default", async () => {
    const outcome = await generate(config({}));
    expect(outcome.code).toBe(0);
    const body = helper(outcome.text, "permitted_tenant_ids");
    expect(body).toContain("statement_timestamp()::text");
    expect(body).not.toContain("transaction_timestamp()");
    expect(outcome.text).not.toContain("permdock_authz_version_current");
  });

  it("keys a transaction memo by the claims and the stored version instead", async () => {
    const outcome = await generate(
      config({ memoLifetime: "transaction" }, { memberships: [] }),
    );
    expect(outcome.code).toBe(0);
    const body = helper(outcome.text, "permitted_tenant_ids");
    expect(body).not.toContain("statement_timestamp()");
    expect(body).toContain(
      `coalesce((select auth.jwt()) ->> 'session_id', ''),
      md5(coalesce(current_setting('request.jwt.claims', true), '')),
      coalesce((select "permdock".permdock_authz_version_current())::text, ''),
      transaction_timestamp()::text
    ))`,
    );
    // permdock_has and the member sets share the same key
    expect(helper(outcome.text, "permdock_has")).toContain(
      "transaction_timestamp()::text",
    );
    const version = helper(outcome.text, "permdock_authz_version_current");
    expect(version).toContain(
      "returns bigint\nlanguage plpgsql\nstable\nsecurity definer",
    );
    expect(version).toContain(
      `select v.version from "permdock"."permdock_authz_version" v where v.user_id = `,
    );
    expect(outcome.text).toContain(
      'grant execute on function "permdock".permdock_authz_version_current() to authenticated;',
    );
  });

  it("leaves the version out when the hook keeps none", async () => {
    const outcome = await generate(
      config(
        { memoLifetime: "transaction" },
        { memberships: [], version: false },
      ),
    );
    expect(outcome.code).toBe(0);
    const body = helper(outcome.text, "permitted_tenant_ids");
    expect(body).toContain("transaction_timestamp()::text");
    expect(body).toContain(
      "md5(coalesce(current_setting('request.jwt.claims', true), ''))",
    );
    expect(outcome.text).not.toContain("permdock_authz_version_current");
  });

  it("refuses an unknown lifetime", async () => {
    const outcome = await generate(
      // SAFETY: the test passes a value the type forbids, as a config file can.
      config({ memoLifetime: "request" as never }),
    );
    expect(outcome.code).not.toBe(0);
  });
});
