import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { listPermissions } from "permdock";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "../src/support/postgres.ts";

import { permissions } from "../fixtures/permission-keys-bench/policy.ts";
import { run } from "../src/support/cli-run.ts";
import { startPostgres } from "../src/support/postgres.ts";
import { timing } from "./timing.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/permission-keys-bench");

const USERS = {
  admin: "00000000-0000-4000-8000-0000000000f1",
  mixed: "00000000-0000-4000-8000-0000000000f2",
  custom: "00000000-0000-4000-8000-0000000000f3",
  auditor: "00000000-0000-4000-8000-0000000000f4",
  multi: "00000000-0000-4000-8000-0000000000f5",
  heavy: "00000000-0000-4000-8000-0000000000f6",
} as const;

const REVIEWER = ["area3.read", "area3.update", "area7.delete"];
const TENANTS = Array.from({ length: 12 }, (_, i) => `org-${String(i)}`);
const HEAVY = TENANTS.slice(0, 11);

const SETUP = `
create role authenticated nologin;
create role anon nologin;
grant authenticated, anon to tester;
create schema auth;
create table auth.users (id uuid primary key);
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
grant usage on schema auth to authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
grant usage on schema public to authenticated, anon;
insert into auth.users (id) values ${Object.values(USERS)
  .map((id) => `('${id}')`)
  .join(", ")};
create table public.organization_members (
  organization_id text not null,
  user_id uuid not null references auth.users on delete cascade,
  role text not null
);
insert into public.organization_members values
  ('acme', '${USERS.admin}', 'admin'),
  ('acme', '${USERS.mixed}', 'member'),
  ('acme', '${USERS.mixed}', 'editor'),
  ('acme', '${USERS.mixed}', 'frozen'),
  ('globex', '${USERS.mixed}', 'admin'),
  ('acme', '${USERS.custom}', 'reviewer'),
  ${TENANTS.map((id) => `('${id}', '${USERS.multi}', 'admin')`).join(",\n  ")},
  ${HEAVY.map((id) => `('${id}', '${USERS.heavy}', 'admin')`).join(",\n  ")},
  ('org-0', '${USERS.heavy}', 'frozen'),
  ('acme', '${USERS.heavy}', 'reviewer');
`;

const DATABASE_ROWS = `
insert into permdock.custom_role_permissions (tenant_id, role, permission) values
${REVIEWER.map((key) => `  ('acme', 'reviewer', '${key}')`).join(",\n")};
insert into permdock.user_roles (user_id, role) values
  ('${USERS.auditor}', 'auditor'), ('${USERS.multi}', 'auditor');
`;

const JWT_CLAIMS: Readonly<Record<string, Record<string, unknown>>> = {
  [USERS.admin]: {
    memberships: [{ scope: "tenant", id: "acme", roles: ["admin"] }],
  },
  [USERS.mixed]: {
    memberships: [
      { scope: "tenant", id: "acme", roles: ["member", "editor", "frozen"] },
      { scope: "tenant", id: "globex", roles: ["admin"] },
    ],
  },
  [USERS.custom]: {
    memberships: [
      {
        scope: "tenant",
        id: "acme",
        roles: ["reviewer"],
        grants: { reviewer: REVIEWER },
      },
    ],
  },
  [USERS.auditor]: { user_role: ["auditor"] },
  [USERS.heavy]: {
    memberships: [
      ...HEAVY.map((id) => ({
        scope: "tenant",
        id,
        roles: id === "org-0" ? ["admin", "frozen"] : ["admin"],
      })),
      {
        scope: "tenant",
        id: "acme",
        roles: ["reviewer"],
        grants: { reviewer: REVIEWER },
      },
    ],
  },
  [USERS.multi]: {
    user_role: ["auditor"],
    memberships: TENANTS.map((id) => ({
      scope: "tenant",
      id,
      roles: ["admin"],
    })),
  },
};

const keys = listPermissions(permissions).map((leaf) => leaf.key);

const CASES = [
  [USERS.admin, "acme", {}],
  [USERS.mixed, "acme", {}],
  [USERS.mixed, "globex", {}],
  [
    USERS.mixed,
    "acme",
    { api_key: { scopes: ["area0.read", "area1.update", "area2.read"] } },
  ],
  [USERS.custom, "acme", {}],
  [USERS.auditor, "acme", {}],
] as const;

const median = (values: readonly number[]): number =>
  values.toSorted((a, b) => a - b)[Math.floor(values.length / 2)] ?? 0;

for (const mode of ["database", "jwt"] as const) {
  describe(`permitted_<scope>_permission_keys over 190 keys, ${mode} mode`, () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-permission-keys-bench-"));
    let db: Postgres | undefined;

    beforeAll(async () => {
      const out = join(dir, "rls.sql");
      const result = await run(
        [
          "rls",
          "generate",
          "--target",
          "sql",
          "--authorize",
          mode,
          "--out",
          out,
        ],
        { cwd: FIXTURE },
      );
      if (result.code !== 0) {
        throw new Error(`rls generate: ${result.stdout}`);
      }
      const sql = readFileSync(out, "utf8");
      process.stderr.write(
        `PERMISSION_SQL_BYTES ${mode} ${String(Buffer.byteLength(sql))}\n`,
      );
      db = await startPostgres([
        SETUP,
        sql,
        mode === "database" ? DATABASE_ROWS : "",
      ]);
    }, 240_000);

    afterAll(async () => {
      rmSync(dir, { recursive: true, force: true });
      await db?.stop();
    });

    it("answers every key in one set-based call, as the per-key helpers do, in under a third of their time", async () => {
      if (db === undefined) {
        throw new Error("PermDock: Postgres was not started");
      }
      const target = db;
      expect(keys.length).toBe(190);
      const results: {
        one: number;
        each: number;
        oneKeys: string[];
        eachKeys: string[];
        filtered: string[];
      }[] = [];
      for (const [user, tenant, extra] of CASES) {
        const claims = {
          sub: user,
          role: "authenticated",
          ...(mode === "jwt" ? JWT_CLAIMS[user] : {}),
          ...extra,
        };
        results.push(
          await target.as(
            {
              role: "authenticated",
              settings: { "request.jwt.claims": JSON.stringify(claims) },
            },
            async () => {
              const query = async (sql: string, values: unknown[]) => {
                const start = performance.now();
                const result = await target.tester.query<{ key: string }>(
                  sql,
                  values,
                );
                return {
                  ms: performance.now() - start,
                  keys: result.rows.map((row) => row.key).toSorted(),
                };
              };
              const one: number[] = [];
              const each: number[] = [];
              let oneKeys: string[] = [];
              let eachKeys: string[] = [];
              for (let round = 0; round < 7; round += 1) {
                const single = await query(
                  "select k as key from permdock.permitted_tenant_permission_keys($1) k",
                  [tenant],
                );
                const perKey = await query(
                  "select k.key from unnest($1::text[]) k(key) where (select permdock.permdock_has_permission(k.key)) or $2 in (select permdock.permitted_tenant_ids_by_permission(k.key))",
                  [keys, tenant],
                );
                one.push(single.ms);
                each.push(perKey.ms);
                oneKeys = single.keys;
                eachKeys = perKey.keys;
              }
              const filtered = await query(
                "select k as key from permdock.permitted_tenant_permission_keys($1, $2) k",
                [tenant, ["area3.read", "area3.update", "area0.read", "ghost"]],
              );
              return {
                one: median(one),
                each: median(each),
                oneKeys,
                eachKeys,
                filtered: filtered.keys,
              };
            },
          ),
        );
      }
      expect(results.map((result) => result.oneKeys)).toStrictEqual(
        results.map((result) => result.eachKeys),
      );
      expect(results.map((result) => result.filtered)).toStrictEqual(
        results.map((result) =>
          result.oneKeys.filter((key) =>
            ["area3.read", "area3.update", "area0.read"].includes(key),
          ),
        ),
      );
      expect(results.map((result) => result.oneKeys.length)).toStrictEqual([
        190, 78, 190, 2, 3, 10,
      ]);
      timing("one call against a call per key", () => {
        expect(
          results.filter((result) => result.one * 3 >= result.each),
        ).toStrictEqual([]);
      });
    });

    it("lists overlapping global and tenant keys once and measures the bootstrap across twelve tenants", async () => {
      if (db === undefined) {
        throw new Error("PermDock: Postgres was not started");
      }
      const target = db;
      const claims = {
        sub: USERS.multi,
        role: "authenticated",
        ...(mode === "jwt" ? JWT_CLAIMS[USERS.multi] : {}),
      };
      await target.as(
        {
          role: "authenticated",
          settings: { "request.jwt.claims": JSON.stringify(claims) },
        },
        async () => {
          const all =
            "select k from permdock.permitted_tenant_permission_keys('org-0') k";
          const filtered =
            "select k from permdock.permitted_tenant_permission_keys('org-0', array['area1.read','area1.read',null,'area2.delete','unknown']) k";
          const bootstrap =
            "select permdock.permdock_bootstrap_permissions() as payload";
          expect(
            (await target.tester.query<{ k: string }>(all)).rows.map(
              (row) => row.k,
            ),
          ).toStrictEqual(keys.toSorted());
          expect((await target.tester.query(filtered)).rows).toStrictEqual([
            { k: "area1.read" },
            { k: "area2.delete" },
          ]);
          const result = await target.tester.query<{
            payload: { tenants: Record<string, string> };
          }>(bootstrap);
          expect(
            Object.keys(result.rows[0]?.payload.tenants ?? {}).toSorted(),
          ).toStrictEqual(TENANTS.toSorted());
          for (const [name, sql] of Object.entries({
            all,
            filtered,
            bootstrap,
          })) {
            const times: number[] = [];
            for (let i = 0; i < 16; i += 1) {
              const plan = await target.tester.query<{
                "QUERY PLAN": [{ "Execution Time": number }];
              }>(`explain (analyze, format json) ${sql}`);
              const ms = plan.rows[0]?.["QUERY PLAN"][0]["Execution Time"];
              if (ms !== undefined && i > 0) times.push(ms);
            }
            expect(times).toHaveLength(15);
            process.stderr.write(
              `PERMISSION_MS ${mode}.${name} ${median(times).toFixed(3)}\n`,
            );
          }
        },
      );
    });

    it("reads only the requested grant keys per permission across eleven tenants", async () => {
      if (db === undefined) {
        throw new Error("PermDock: Postgres was not started");
      }
      const admin = db.admin;
      const leaves = listPermissions(permissions);
      const frozen = new Set(
        leaves
          .filter((leaf) => leaf.action !== "read")
          .slice(0, 20)
          .map((leaf) => leaf.key),
      );
      const expected = keys.map((key) => [
        key,
        [
          ...HEAVY.filter((id) => id !== "org-0" || !frozen.has(key)),
          ...(REVIEWER.includes(key) ? ["acme"] : []),
        ].toSorted(),
      ]);
      const claims = JSON.stringify({
        sub: USERS.heavy,
        role: "authenticated",
        ...(mode === "jwt" ? JWT_CLAIMS[USERS.heavy] : {}),
      });
      await admin.query("begin");
      try {
        await admin.query("set local track_functions = 'all'");
        await admin.query("set local role authenticated");
        await admin.query("select set_config('request.jwt.claims', $1, true)", [
          claims,
        ]);
        const answers = await admin.query<{ key: string; ids: string[] }>(
          "select k.key, array(select i from permdock.permitted_tenant_ids_by_permission(k.key) i order by 1) as ids from unnest($1::text[]) k(key)",
          [keys],
        );
        expect(answers.rows.map((row) => [row.key, row.ids])).toStrictEqual(
          expected,
        );
        const conditioned = await admin.query<{ key: string; ids: string[] }>(
          "select k.key, array(select i from permdock.permitted_tenant_ids_by_permission(k.key, true) i order by 1) as ids from unnest($1::text[]) k(key)",
          [keys],
        );
        expect(conditioned.rows.map((row) => [row.key, row.ids])).toStrictEqual(
          expected,
        );
        const calls = async (): Promise<number> => {
          const result = await admin.query<{ n: string }>(
            "select coalesce(pg_stat_get_xact_function_calls('permdock.permdock_role_grant_keys(text, text)'::regprocedure), 0)::text as n",
          );
          return Number(result.rows[0]?.n);
        };
        const before = await calls();
        const times: number[] = [];
        for (let round = 0; round < 25; round += 1) {
          const plan = await admin.query<{
            "QUERY PLAN": [{ "Execution Time": number }];
          }>(
            `explain (analyze, format json) select count(*) from unnest($1::text[]) k(key) cross join lateral permdock.permitted_tenant_ids_by_permission(k.key) i`,
            [keys],
          );
          const ms = plan.rows[0]?.["QUERY PLAN"][0]["Execution Time"];
          if (ms !== undefined) times.push(ms);
        }
        const roleKeyCalls = (await calls()) - before;
        const total = times.reduce((sum, ms) => sum + ms, 0);
        process.stderr.write(
          `PERMISSION_MS ${mode}.by_permission_x${String(times.length * keys.length)} total=${total.toFixed(1)} median_round=${median(times).toFixed(3)} role_grant_keys_calls=${String(roleKeyCalls)}\n`,
        );
        expect(roleKeyCalls).toBe(0);
      } finally {
        await admin.query("rollback");
      }
    });

    it.runIf(mode === "database")(
      "answers for a named user with a key filter",
      async () => {
        if (db === undefined) {
          throw new Error("PermDock: Postgres was not started");
        }
        const named = await db.admin.query<{ key: string }>(
          "select k as key from permdock.permitted_tenant_permission_keys_for($1, 'acme', array['area3.read', 'area7.delete', 'area9.read']) k",
          [USERS.custom],
        );
        expect(named.rows.map((row) => row.key)).toStrictEqual([
          "area3.read",
          "area7.delete",
        ]);
        const all = await db.admin.query<{ key: string }>(
          "select k as key from permdock.permitted_tenant_permission_keys_for($1, 'acme') k",
          [USERS.mixed],
        );
        expect(all.rows).toHaveLength(78);
      },
    );
  });
}
