import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { authorizationProvider } from "permdock/better-supabase";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { SupabasePostgres } from "./support/supabase-postgres.ts";

import { defined } from "./support/defined.ts";
import { withoutContainers } from "./support/postgres-17.ts";
import { startSupabasePostgres } from "./support/supabase-postgres.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const EXAMPLE = join(HERE, "../../../apps/examples/next-better-supabase");
const MIGRATIONS = join(EXAMPLE, "supabase/migrations");

const provider = authorizationProvider({
  manifest: readFileSync(join(EXAMPLE, "permdock.manifest.json"), "utf8"),
  catalog: readFileSync(join(EXAMPLE, "permissions.catalog.json"), "utf8"),
  portalSubjects: true,
});

/**
 * Templates better-supabase reads as rows: `from <template> as g(tenant,
 * subject_type, subject_id)`.
 */
const ROW_TEMPLATES: ReadonlySet<string> = new Set([
  "portalSubjects",
  "portalParties",
]);

const LITERALS: Readonly<Record<string, string>> = {
  permission: "'quotes.read'",
  user: "'00000000-0000-4000-8000-000000000001'::uuid",
  role: "'owner'",
  action: "'read'",
  tenant: "'00000000-0000-4000-8000-000000000002'",
  resource: "'organization'",
  id: "'00000000-0000-4000-8000-000000000002'",
  kind: "'ai-tool'",
  subject: "'00000000-0000-4000-8000-000000000003'",
  requester: "'00000000-0000-4000-8000-000000000001'",
};

describe.skipIf(withoutContainers())(
  "authorizationProvider against the example's migrations",
  () => {
    let db: SupabasePostgres | undefined;

    beforeAll(async () => {
      db = await startSupabasePostgres();
      for (const file of readdirSync(MIGRATIONS).toSorted()) {
        await db.owner.query(readFileSync(join(MIGRATIONS, file), "utf8"));
      }
    }, 300_000);

    afterAll(async () => {
      await db?.stop();
    });

    it("finds every required function, executable by its role", async () => {
      const { owner } = defined(db);
      const requires = provider.requires ?? [];
      expect(requires.length).toBeGreaterThan(0);
      for (const { function: fn, args, role } of requires) {
        const signature = `${fn}(${args ?? ""})`;
        const { rows } = await owner.query<{
          found: boolean;
          executable: boolean | null;
        }>(
          `select to_regprocedure($1) is not null as found,
           case when to_regprocedure($1) is not null
             then has_function_privilege($2, $1, 'execute') end as executable`,
          [signature, role],
        );
        expect({ signature, ...rows[0] }).toStrictEqual({
          signature,
          found: true,
          executable: true,
        });
      }
    });

    it("runs every template at every scope", async () => {
      const { owner } = defined(db);
      for (const [name, template] of Object.entries(provider.functions)) {
        if (template === undefined) continue;
        for (const { name: scope } of provider.scopes) {
          const sql = (name === "subject" ? `${template}()` : template)
            .replaceAll("{scope}", scope)
            .replaceAll(
              /\{(\w+)\}/gu,
              (_: string, key: string) => LITERALS[key] ?? "",
            );
          const query = ROW_TEMPLATES.has(name)
            ? `select * from ${sql} as g(tenant, subject_type, subject_id)`
            : `select ${sql}`;
          await expect(
            owner.query(query),
            `${name} at ${scope}`,
          ).resolves.toBeDefined();
        }
      }
    });

    it("runs permitted for a scope instance and for another resource", async () => {
      const template = provider.functions.permitted;
      expect(template).toBeDefined();
      for (const resource of ["'organization'", "'customer'", "'quotes'"]) {
        const sql = (template ?? "").replaceAll(
          /\{(\w+)\}/gu,
          (_: string, key: string) =>
            key === "resource" ? resource : (LITERALS[key] ?? ""),
        );
        const { rows } = await defined(db).owner.query<{ permitted: boolean }>(
          `select ${sql} as permitted`,
        );
        expect({ resource, permitted: rows[0]?.permitted }).toStrictEqual({
          resource,
          permitted: false,
        });
      }
    });

    it("names the token hook the migrations create", async () => {
      const { rows } = await defined(db).owner.query<{ found: boolean }>(
        "select to_regprocedure($1) is not null as found",
        [`${defined(provider.tokenHook).function}(jsonb)`],
      );
      expect(rows[0]?.found).toBe(true);
    });
  },
);
