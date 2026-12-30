import { extract, plan, renderApplyScript } from "@supabase/pg-delta";
import { readdirSync, readFileSync } from "node:fs";
import { Client, Pool } from "pg";
import { describe, expect, it } from "vitest";

import { startPostgres17 } from "./support/postgres-17.ts";

const example = new URL(
  "../../../apps/examples/next-better-supabase/",
  import.meta.url,
);

describe("better-supabase example forward migrations", () => {
  it("replays the 0.25 forward migration with the claim hook and removal trigger", async () => {
    const database = await startPostgres17();
    const client = new Client({ connectionString: database.url });
    await client.connect();
    try {
      await client.query(
        readFileSync(new URL("scripts/auth-stub.sql", example), "utf8"),
      );
      const migrations = new URL("supabase/migrations/", example);
      for (const file of readdirSync(migrations)
        .filter((name) => name.endsWith(".sql"))
        .toSorted()) {
        await client.query(readFileSync(new URL(file, migrations), "utf8"));
      }
      await client.query(
        readFileSync(new URL("supabase/seed.sql", example), "utf8"),
      );
      const pool = new Pool({ connectionString: database.url });
      try {
        const replayed = await extract(pool);
        for (const file of [
          "900_better_supabase_003_audit.sql",
          "900_better_supabase_004_memberships.sql",
          "900_better_supabase_019_permissions.sql",
          "900_better_supabase_020_impersonation.sql",
          "900_better_supabase_021_organizations.sql",
          "900_better_supabase_028_api_keys.sql",
          "900_better_supabase_068_relations.sql",
          "900_better_supabase_077_approvals.sql",
          "permdock/functions/custom_access_token_hook.sql",
        ]) {
          const source = readFileSync(
            new URL(
              `../../../apps/examples/next-better-supabase/supabase/schemas/${file}`,
              import.meta.url,
            ),
            "utf8",
          );
          // Declarative files drop `if not exists` and `drop policy`. Replaying
          // them over the migrations has to skip objects and columns the
          // migrations created and replace policies, triggers and constraints.
          const sql = source
            .replaceAll(
              /^create policy ("[^"]+"|\w+)\s+on ((?:"[^"]+"|\w+)\.(?:"[^"]+"|\w+))/gmu,
              "drop policy if exists $1 on $2;\ncreate policy $1 on $2",
            )
            .replaceAll(
              /^(alter table [^\n]+)\s+add constraint ("[^"]+"|\w+)/gmu,
              "$1 drop constraint if exists $2;\n$1 add constraint $2",
            )
            .replaceAll(/^create trigger /gmu, "create or replace trigger ")
            .replaceAll(
              /^create constraint trigger ("[^"]+"|\w+)([\s\S]*?\bon ((?:"[^"]+"|\w+)\.(?:"[^"]+"|\w+)))/gmu,
              "drop trigger if exists $1 on $3;\ncreate constraint trigger $1$2",
            )
            .replaceAll(
              /^(create (?:schema|table|(?:unique )?index)) (?!if not exists)/gmu,
              "$1 if not exists ",
            )
            .replaceAll(
              /^(alter table [^\n]+\s+add column) (?!if not exists)/gmu,
              "$1 if not exists ",
            );
          await client.query(sql);
        }
        const declared = await extract(pool);
        expect(
          renderApplyScript(plan(replayed.factBase, declared.factBase)).trim(),
        ).toBe("");
      } finally {
        await pool.end();
      }
      const functions = await client.query<{ hook: string; tenant: string }>(`
      select pg_get_functiondef('permdock.custom_access_token_hook(jsonb)'::regprocedure) as hook,
        pg_get_functiondef('better_supabase.current_tenant_id()'::regprocedure) as tenant
    `);
      expect(functions.rows[0]?.hook).toContain(
        "claims -> 'app_metadata' ->> 'tenant_id'",
      );
      expect(functions.rows[0]?.tenant).not.toContain("x-bsb-tenant");
      const member = await client.query<{
        user_id: string;
        organization_id: string;
      }>(
        "select user_id, organization_id from public.organization_memberships where role = 'member' limit 1",
      );
      const row = member.rows[0];
      expect(row).toBeDefined();
      if (row === undefined) throw new Error("seed membership missing");
      const otherOrg = await client.query<{ id: string }>(
        "select id from public.organizations where id <> $1 limit 1",
        [row.organization_id],
      );
      const secondOrgId = otherOrg.rows[0]?.id;
      expect(secondOrgId).toBeDefined();
      if (secondOrgId === undefined)
        throw new Error("second organization missing");

      // Tenant-scoped pending uniqueness (approval_requests_pending_tenant_idx):
      // two tenants may hold pending requests for the same (subject_type, subject_id, action),
      // while a duplicate pending request in the same tenant fails with 23505.
      const approvalPolicy = JSON.stringify({
        steps: [{ approvers: { users: [row.user_id] }, required: 1 }],
      });
      const firstRequest = await client.query<{ id: string }>(
        `insert into better_supabase.approval_requests (tenant_id, subject_type, subject_id, action, policy)
         values ($1, 'quote', 'shared-quote-1', 'publish', $2::jsonb)
         returning id`,
        [row.organization_id, approvalPolicy],
      );
      const requestId = firstRequest.rows[0]?.id;
      expect(requestId).toBeDefined();
      await expect(
        client.query(
          `insert into better_supabase.approval_requests (tenant_id, subject_type, subject_id, action, policy)
           values ($1, 'quote', 'shared-quote-1', 'publish', $2::jsonb)`,
          [secondOrgId, approvalPolicy],
        ),
      ).resolves.toBeDefined();
      await expect(
        client.query(
          `insert into better_supabase.approval_requests (tenant_id, subject_type, subject_id, action, policy)
           values ($1, 'quote', 'shared-quote-1', 'publish', $2::jsonb)`,
          [row.organization_id, approvalPolicy],
        ),
      ).rejects.toMatchObject({ code: "23505" });

      // Active approver membership: a named approver is eligible while a member
      // of the request's tenant and loses eligibility once removed.
      await client.query("select set_config('request.jwt.claims', $1, false)", [
        JSON.stringify({ sub: row.user_id, role: "authenticated" }),
      ]);
      const eligibleBefore = await client.query<{ ok: boolean }>(
        "select better_supabase.approval_eligible($1::uuid) as ok",
        [requestId],
      );
      expect(eligibleBefore.rows[0]?.ok).toBe(true);

      await client.query(
        "update auth.users set raw_app_meta_data = jsonb_build_object('tenant_id', $2::text, 'retained', true) where id = $1",
        [row.user_id, row.organization_id],
      );
      await client.query(
        "delete from public.organization_memberships where user_id = $1 and organization_id = $2",
        [row.user_id, row.organization_id],
      );
      const eligibleAfter = await client.query<{ ok: boolean }>(
        "select better_supabase.approval_eligible($1::uuid) as ok",
        [requestId],
      );
      expect(eligibleAfter.rows[0]?.ok).toBe(false);
      const user = await client.query<{ raw_app_meta_data: unknown }>(
        "select raw_app_meta_data from auth.users where id = $1",
        [row.user_id],
      );
      expect(user.rows[0]?.raw_app_meta_data).toStrictEqual({ retained: true });
    } finally {
      await client.end();
      await database.stop();
    }
  }, 60_000);
});
