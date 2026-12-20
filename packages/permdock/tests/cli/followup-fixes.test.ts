import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";

import { convertSingleFileLayout } from "../../src/cli/core/output-files.ts";
import { projectContext } from "../../src/cli/generate/context.ts";
import { policyModel } from "../../src/cli/generate/model.ts";
import { betterSupabase } from "../../src/cli/generate/plugins/better-supabase.ts";
import { run } from "../../src/cli/index.ts";
import {
  definePermissions,
  definePolicy,
  resource,
  role,
  allow,
} from "../../src/index.ts";

const tempDirs: string[] = [];

function makeTempDir(prefix = "permdock-followup-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function cleanupTempDirs(): void {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}

describe("Track 1: external helper retention and cache invalidation", () => {
  afterEach(cleanupTempDirs);

  it("retains helpers referenced only by hand-written schema SQL and invalidates warm cache when that SQL changes", async () => {
    const cwd = makeTempDir("permdock-ext-helpers-");
    const cacheDir = join(cwd, ".cache");
    const schemasDir = join(cwd, "supabase", "schemas");
    mkdirSync(join(schemasDir, "public", "functions"), { recursive: true });
    mkdirSync(join(schemasDir, "public", "tables"), { recursive: true });

    writeFileSync(
      join(cwd, "supabase", "config.toml"),
      `[experimental.pgdelta]\nenabled = true\ndeclarative_schema_path = "schemas"\n`,
    );

    writeFileSync(
      join(schemasDir, "public", "tables", "invoices.sql"),
      `create table public.invoices (\n  id uuid primary key,\n  organization_id uuid not null\n);\n`,
    );

    writeFileSync(
      join(cwd, "policy.ts"),
      `import { allow, definePermissions, definePolicy, resource, role } from ${JSON.stringify(join(import.meta.dirname, "../../src/index.ts"))};\n` +
        `export const permissions = definePermissions({\n` +
        `  invoice: resource({\n` +
        `    actions: ["read"],\n` +
        `    collection: ["list"],\n` +
        `    relations: { org: { field: "organization_id", memberOf: "organization" } },\n` +
        `  }),\n` +
        `});\n` +
        `export const policy = definePolicy(permissions, {\n` +
        `  subject: () => null,\n` +
        `  scopes: { organization: { key: "organization_id" } },\n` +
        `  roles: [role("admin", [allow([permissions.invoice.list, permissions.invoice.read])], { on: "organization" })],\n` +
        `});\n`,
    );

    writeFileSync(
      join(cwd, "permdock.config.ts"),
      `import { rls } from ${JSON.stringify(join(import.meta.dirname, "../../src/cli/generate/plugins/rls.ts"))};\n` +
        `export default {\n` +
        `  permissions: "./policy.ts",\n` +
        `  policy: "./policy.ts",\n` +
        `  plugins: [rls({ split: ["helpers", "seeds", "policies"], seeds: { out: "supabase/migrations/" }, schemas: "pg-delta" })],\n` +
        `  rls: {\n` +
        `    dialect: "supabase",\n` +
        `    helpersProfile: "minimal",\n` +
        `    tables: { invoice: { table: "public.invoices", ownership: "helpers-only" } },\n` +
        `  },\n` +
        `};\n`,
    );

    // Cold run with no hand-written RPC referencing permitted_organization_ids.
    const cold = await run(["generate", "--cache-dir", cacheDir, "--json"], {
      cwd,
    });
    expect(cold.code, `${cold.stderr}\n${cold.stdout}`).toBe(0);
    const helpersPath = join(schemasDir, "permdock", "helpers.sql");
    expect(existsSync(helpersPath)).toBe(true);
    const beforeHelpers = readFileSync(helpersPath, "utf8");
    expect(beforeHelpers).not.toContain("permitted_organization_ids(");

    // Warm rerun with no edits must hit the cache (skipped).
    const warmHit = await run(["generate", "--cache-dir", cacheDir, "--json"], {
      cwd,
    });
    expect(warmHit.code, `${warmHit.stderr}\n${warmHit.stdout}`).toBe(0);
    // SAFETY: --json emits cli-result-v2 JSON with data.summary.
    const warmData = JSON.parse(warmHit.stdout) as {
      readonly data?: {
        readonly summary?: {
          readonly skipped?: number;
          readonly updated?: number;
          readonly created?: number;
        };
      };
    };
    expect(warmData.data?.summary?.skipped).toBeGreaterThan(0);
    expect(warmData.data?.summary?.updated).toBe(0);
    expect(warmData.data?.summary?.created).toBe(0);

    // Add a hand-written RPC referencing permitted_organization_ids.
    const rpcPath = join(
      schemasDir,
      "public",
      "functions",
      "invoice_summary.sql",
    );
    writeFileSync(
      rpcPath,
      `create or replace function public.invoice_summary() returns bigint language sql stable as $$\n` +
        `  select count(*) from public.invoices\n` +
        `  where organization_id in (select * from permdock.permitted_organization_ids('invoice.list'));\n` +
        `$$;\n`,
    );

    // Warm rerun after editing only the hand-written RPC must invalidate cache and retain the helper.
    const afterAdd = await run(
      ["generate", "--cache-dir", cacheDir, "--json"],
      { cwd },
    );
    expect(afterAdd.code, `${afterAdd.stderr}\n${afterAdd.stdout}`).toBe(0);
    const afterAddHelpers = readFileSync(helpersPath, "utf8");
    expect(afterAddHelpers).toContain("permitted_organization_ids(");
    expect(afterAddHelpers).not.toContain("permdock_organization_has(");

    // Edit the hand-written RPC to reference permdock_organization_has (which transitively calls permitted_organization_ids).
    writeFileSync(
      rpcPath,
      `create or replace function public.invoice_summary(p_org uuid) returns boolean language sql stable as $$\n` +
        `  select permdock.permdock_organization_has('invoice.read', p_org);\n` +
        `$$;\n`,
    );

    const afterEdit = await run(
      ["generate", "--cache-dir", cacheDir, "--json"],
      { cwd },
    );
    expect(afterEdit.code, `${afterEdit.stderr}\n${afterEdit.stdout}`).toBe(0);
    const afterEditHelpers = readFileSync(helpersPath, "utf8");
    expect(afterEditHelpers).toContain("permdock_organization_has(");
    expect(afterEditHelpers).toContain("permitted_organization_ids(");

    // Removing the helper reference from the hand-written RPC invalidates cache and drops both helpers again.
    writeFileSync(
      rpcPath,
      `create or replace function public.invoice_summary() returns bigint language sql stable as $$\n` +
        `  select 1::bigint;\n` +
        `$$;\n`,
    );

    const afterRemove = await run(
      ["generate", "--cache-dir", cacheDir, "--json"],
      { cwd },
    );
    expect(
      afterRemove.code,
      `${afterRemove.stderr}\n${afterRemove.stdout}`,
    ).toBe(0);
    const afterRemoveHelpers = readFileSync(helpersPath, "utf8");
    expect(afterRemoveHelpers).not.toContain("permdock_organization_has(");
    expect(afterRemoveHelpers).not.toContain("permitted_organization_ids(");
  });
});

describe("Track 1: custom-schema legacy and localized policy detection", () => {
  afterEach(cleanupTempDirs);

  it("detects legacy single-file policies under {schema}/policies/permdock.sql when rls.schema !== 'permdock'", () => {
    const cwd = makeTempDir("permdock-custom-schema-");
    const legacyRel = "supabase/schemas/authz/policies/permdock.sql";
    mkdirSync(join(cwd, "supabase/schemas/authz/policies"), {
      recursive: true,
    });
    writeFileSync(
      join(cwd, legacyRel),
      "-- generated by permdock generate --only rls\n",
    );

    const planned = [
      {
        part: "policies:public.invoices",
        rel: "supabase/schemas/public/policies/invoices.sql",
        text: "-- policies\n",
      },
    ];

    const detected = convertSingleFileLayout({
      cwd,
      schemaDir: "supabase/schemas",
      schema: "authz",
      plannedFiles: planned,
    });
    expect(detected.ok).toBe(false);
    expect(detected.conflicts).toStrictEqual([legacyRel]);

    const applied = convertSingleFileLayout({
      cwd,
      schemaDir: "supabase/schemas",
      schema: "authz",
      plannedFiles: planned,
      apply: true,
    });
    expect(applied.ok).toBe(true);
    expect(applied.removed).toStrictEqual([legacyRel]);
    expect(existsSync(join(cwd, legacyRel))).toBe(false);
  });

  it("treats {schema}/policies/permdock.sql as single-file (not localized) when planning custom-schema single-file policies", () => {
    const cwd = makeTempDir("permdock-custom-schema-single-");
    const singleRel = "supabase/schemas/authz/policies/permdock.sql";
    mkdirSync(join(cwd, "supabase/schemas/authz/policies"), {
      recursive: true,
    });
    writeFileSync(
      join(cwd, singleRel),
      "-- generated by permdock generate --only rls\n",
    );

    const result = convertSingleFileLayout({
      cwd,
      schemaDir: "supabase/schemas",
      schema: "authz",
      plannedFiles: [
        { part: "policies", rel: singleRel, text: "-- policies\n" },
      ],
    });
    expect(result.ok).toBe(true);
    expect(result.conflicts).toStrictEqual([]);
  });

  it("refuses localized CLI generation when a legacy custom-schema single-file policy remains on disk", async () => {
    const cwd = makeTempDir("permdock-custom-schema-cli-");
    const schemasDir = join(cwd, "supabase", "schemas");
    mkdirSync(join(schemasDir, "authz", "policies"), { recursive: true });
    mkdirSync(join(schemasDir, "public", "tables"), { recursive: true });
    writeFileSync(
      join(cwd, "supabase", "config.toml"),
      `[experimental.pgdelta]\nenabled = true\ndeclarative_schema_path = "schemas"\n`,
    );
    writeFileSync(
      join(schemasDir, "public", "tables", "invoices.sql"),
      `create table public.invoices (id uuid primary key, organization_id uuid not null);\n`,
    );
    writeFileSync(
      join(schemasDir, "authz", "policies", "permdock.sql"),
      `-- generated by permdock generate --only rls\n`,
    );
    writeFileSync(
      join(cwd, "policy.ts"),
      `import { allow, definePermissions, definePolicy, resource, role } from ${JSON.stringify(join(import.meta.dirname, "../../src/index.ts"))};\n` +
        `export const permissions = definePermissions({\n` +
        `  invoice: resource({\n` +
        `    actions: ["read"],\n` +
        `    collection: ["list"],\n` +
        `    relations: { org: { field: "organization_id", memberOf: "organization" } },\n` +
        `  }),\n` +
        `});\n` +
        `export const policy = definePolicy(permissions, {\n` +
        `  subject: () => null,\n` +
        `  scopes: { organization: { key: "organization_id" } },\n` +
        `  roles: [role("admin", [allow([permissions.invoice.list, permissions.invoice.read])], { on: "organization" })],\n` +
        `});\n`,
    );
    writeFileSync(
      join(cwd, "permdock.config.ts"),
      `import { rls } from ${JSON.stringify(join(import.meta.dirname, "../../src/cli/generate/plugins/rls.ts"))};\n` +
        `export default {\n` +
        `  permissions: "./policy.ts",\n` +
        `  policy: "./policy.ts",\n` +
        `  plugins: [rls({ split: ["helpers", "seeds", "policies"], seeds: { out: "supabase/migrations/" }, schemas: "pg-delta" })],\n` +
        `  rls: {\n` +
        `    dialect: "supabase",\n` +
        `    schema: "authz",\n` +
        `    layout: "localized",\n` +
        `    tables: { invoice: { table: "public.invoices", ownership: "managed" } },\n` +
        `  },\n` +
        `};\n`,
    );

    const refused = await run(["generate", "--no-cache"], { cwd });
    expect(refused.code).toBe(2);
    expect(refused.stderr + refused.stdout).toContain(
      "supabase/schemas/authz/policies/permdock.sql",
    );
  });
});

describe("Track 1: betterSupabase bridge validation and emission parity", () => {
  afterEach(cleanupTempDirs);

  it("shares rls.tables mapping between doctor validation and emission without duplicating options.tables", async () => {
    const cwd = makeTempDir("permdock-bsb-parity-");
    const snapshotPath = join(cwd, "bsb-snapshot.json");
    writeFileSync(
      snapshotPath,
      JSON.stringify({
        version: 3,
        schemas: ["public"],
        generator: {
          schemas: [{ name: "public" }],
          tables: [
            {
              id: 1,
              schema: "public",
              name: "billing_records",
              columns: [
                {
                  table_id: 1,
                  schema: "public",
                  table: "billing_records",
                  name: "id",
                  format: "uuid",
                  data_type: "uuid",
                  is_nullable: false,
                },
                {
                  table_id: 1,
                  schema: "public",
                  table: "billing_records",
                  name: "organization_id",
                  format: "uuid",
                  data_type: "uuid",
                  is_nullable: false,
                },
                {
                  table_id: 1,
                  schema: "public",
                  table: "billing_records",
                  name: "total",
                  format: "int4",
                  data_type: "integer",
                  is_nullable: false,
                },
              ],
            },
          ],
          functions: [],
          types: [],
        },
      }),
    );

    const invoiceSchema = z.object({
      id: z.string(),
      organization_id: z.string(),
      total: z.number(),
    });
    const permissions = definePermissions({
      invoice: resource(invoiceSchema, {
        id: "id",
        actions: ["read"],
        collection: ["list"],
        relations: {
          org: { field: "organization_id", memberOf: "organization" },
        },
      }),
    });
    const policy = definePolicy(permissions, {
      subject: () => null,
      scopes: { organization: { key: "organization_id" } },
      roles: [
        role(
          "admin",
          [allow([permissions.invoice.list, permissions.invoice.read])],
          { on: "organization" },
        ),
      ],
    });

    const plugin = betterSupabase({
      snapshot: "./bsb-snapshot.json",
      out: "src/permdock-bridge.ts",
      strict: true,
    });

    // Direct plugin.doctor call with ProjectContext carrying config.rls.tables.
    const ctx = await projectContext(cwd, {
      rls: { tables: { invoice: { table: "public.billing_records" } } },
    });
    const findings = (await plugin.doctor?.(policyModel(policy), ctx)) ?? [];
    expect(
      findings.filter((f) => f.code === "BSB_MISSING_TABLE"),
    ).toStrictEqual([]);

    // End-to-end CLI generate + doctor with mapping only in config.rls.tables.
    writeFileSync(
      join(cwd, "policy.ts"),
      `import { z } from "zod";\n` +
        `import { allow, definePermissions, definePolicy, resource, role } from ${JSON.stringify(join(import.meta.dirname, "../../src/index.ts"))};\n` +
        `export const permissions = definePermissions({\n` +
        `  invoice: resource(\n` +
        `    z.object({ id: z.string(), organization_id: z.string(), total: z.number() }),\n` +
        `    {\n` +
        `      id: "id",\n` +
        `      actions: ["read"],\n` +
        `      collection: ["list"],\n` +
        `      relations: { org: { field: "organization_id", memberOf: "organization" } },\n` +
        `    },\n` +
        `  ),\n` +
        `});\n` +
        `export const policy = definePolicy(permissions, {\n` +
        `  subject: () => null,\n` +
        `  scopes: { organization: { key: "organization_id" } },\n` +
        `  roles: [role("admin", [allow([permissions.invoice.list, permissions.invoice.read])], { on: "organization", min: 1 })],\n` +
        `});\n`,
    );

    writeFileSync(
      join(cwd, "permdock.config.ts"),
      `import { betterSupabase } from ${JSON.stringify(join(import.meta.dirname, "../../src/cli/generate/plugins/better-supabase.ts"))};\n` +
        `export default {\n` +
        `  permissions: "./policy.ts",\n` +
        `  policy: "./policy.ts",\n` +
        `  plugins: [betterSupabase({ snapshot: "./bsb-snapshot.json", out: "src/permdock-bridge.ts", strict: true })],\n` +
        `  rls: {\n` +
        `    tables: { invoice: { table: "public.billing_records" } },\n` +
        `  },\n` +
        `};\n`,
    );

    const generated = await run(["generate", "--no-cache"], { cwd });
    expect(generated.code, `${generated.stderr}\n${generated.stdout}`).toBe(0);
    expect(generated.stdout + generated.stderr).not.toContain(
      "BSB_MISSING_TABLE",
    );
    expect(existsSync(join(cwd, "src/permdock-bridge.ts"))).toBe(true);

    const doctored = await run(
      ["doctor", "--ignore", "PD004", "--ignore", "PD005", "--ignore", "PD006"],
      { cwd },
    );
    expect(doctored.code, `${doctored.stderr}\n${doctored.stdout}`).toBe(0);
    expect(doctored.stdout + doctored.stderr).not.toContain(
      "BSB_MISSING_TABLE",
    );
  });
});
