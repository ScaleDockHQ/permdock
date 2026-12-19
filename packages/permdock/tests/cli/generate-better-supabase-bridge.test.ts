import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";

import type {
  BetterSupabaseGeneratorInput,
  BetterSupabaseSnapshot,
  PostgrestGeneratorMetadata,
} from "../../src/cli/generate/plugins/better-supabase.ts";

import { projectContext } from "../../src/cli/generate/context.ts";
import { policyModel } from "../../src/cli/generate/model.ts";
import { orderPlugins } from "../../src/cli/generate/plugin.ts";
import {
  betterSupabase,
  betterSupabaseGenerator,
  emitBetterSupabaseBridge,
  normalizeSchemaInput,
  validateBetterSupabaseSchema,
} from "../../src/cli/generate/plugins/better-supabase.ts";
import { rls } from "../../src/cli/generate/plugins/rls.ts";
import { supabaseHook } from "../../src/cli/generate/plugins/supabase-hook.ts";
import { supabase } from "../../src/cli/generate/plugins/supabase.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "permdock-bsb-bridge-"));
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

const invoiceSchema = z.object({
  id: z.string(),
  organization_id: z.string(),
  customer_email: z.email().min(5),
  status: z.enum(["draft", "sent", "paid"]),
  notes: z.string().nullable(),
  tag: z.enum(["vip", "standard"]),
});

const permissions = definePermissions({
  invoice: resource(invoiceSchema, { id: "id", actions: ["read", "update"] }),
});

const member = role("member", [allow(permissions.invoice.read)]);

const policy = definePolicy(permissions, {
  roles: [member],
  subject: (
    user: { readonly id: string; readonly roles: readonly string[] } | null,
  ) => (user === null ? null : { id: user.id, roles: user.roles }),
});

const model = policyModel(policy);

const sampleMetadata: PostgrestGeneratorMetadata = {
  schemas: [{ name: "public" }],
  types: [
    {
      id: 1,
      schema: "public",
      name: "invoice_status",
      enums: ["draft", "sent", "paid"],
    },
  ],
  tables: [
    {
      id: 10,
      schema: "public",
      name: "invoices",
      columns: [
        { name: "id", format: "uuid", is_nullable: false },
        { name: "organization_id", format: "uuid", is_nullable: false },
        { name: "customer_email", format: "text", is_nullable: false },
        {
          name: "status",
          format: "invoice_status",
          is_nullable: false,
          enums: ["draft", "sent", "paid"],
        },
        { name: "notes", format: "text", is_nullable: true },
        { name: "tag", format: "text", is_nullable: false },
      ],
    },
  ],
  functions: [
    {
      schema: "public",
      name: "archive_invoice",
      args: [{ name: "p_invoice_id", format: "uuid", has_default: false }],
      return_type: "bool",
      is_set_returning_function: false,
      behavior: "VOLATILE",
    },
  ],
};

const sampleSnapshot: BetterSupabaseSnapshot = {
  version: 3,
  schemas: ["public"],
  generator: sampleMetadata,
  extras: { tables: [], buckets: [], realtime: [] },
};

const sampleGeneratorInput: BetterSupabaseGeneratorInput = {
  introspection: sampleMetadata,
  config: {
    schemas: ["public"],
    output: "src/lib/supabase/schema.generated.ts",
    databaseTypesOutput: "src/lib/supabase/database.types.ts",
    casing: "camel",
    json: {},
  },
  provenance: { source: "live", unavailable: [] },
  model: {
    tables: [
      {
        key: "invoices",
        schema: "public",
        name: "invoices",
        casing: "camel",
        columns: [
          {
            app: "id",
            db: "id",
            tsType: "string",
            nullable: false,
            optional: false,
            readonly: false,
            values: undefined,
            json: false,
          },
          {
            app: "organizationId",
            db: "organization_id",
            tsType: "string",
            nullable: false,
            optional: false,
            readonly: false,
            values: undefined,
            json: false,
          },
          {
            app: "customerEmail",
            db: "customer_email",
            tsType: "string",
            nullable: false,
            optional: false,
            readonly: false,
            values: undefined,
            json: false,
          },
          {
            app: "status",
            db: "status",
            tsType: '"draft" | "sent" | "paid"',
            nullable: false,
            optional: false,
            readonly: false,
            values: ["draft", "sent", "paid"],
            json: false,
          },
          {
            app: "notes",
            db: "notes",
            tsType: "string",
            nullable: true,
            optional: true,
            readonly: false,
            values: undefined,
            json: false,
          },
          {
            app: "tag",
            db: "tag",
            tsType: "string",
            nullable: false,
            optional: false,
            readonly: false,
            values: undefined,
            json: false,
          },
        ],
      },
    ],
    enums: [
      {
        schema: "public",
        name: "invoice_status",
        values: ["draft", "sent", "paid"],
      },
    ],
    functions: [
      {
        key: "archiveInvoice",
        schema: "public",
        args: [
          {
            name: "p_invoice_id",
            tsType: "string",
            optional: false,
            values: undefined,
          },
        ],
        returns: "boolean",
        returnsSet: false,
        volatility: "volatile",
      },
    ],
  },
};

describe("better-supabase generator bridge", () => {
  afterEach(cleanupTempDirs);

  it("normalizes live GeneratorInput, v3 Snapshot, and standalone GeneratorMetadata through one mapper", () => {
    const fromLive = normalizeSchemaInput(sampleGeneratorInput);
    const fromSnapshot = normalizeSchemaInput(sampleSnapshot, {
      casing: "camel",
    });
    const fromMetadata = normalizeSchemaInput(sampleMetadata, {
      casing: "camel",
    });

    expect(fromLive.source).toBe("live");
    expect(fromSnapshot.source).toBe("snapshot");
    expect(fromMetadata.source).toBe("metadata");
    expect(fromMetadata.unavailable).toContain("policies");

    expect(fromLive.tables[0]?.columns.map((c) => [c.app, c.db])).toStrictEqual(
      fromSnapshot.tables[0]?.columns.map((c) => [c.app, c.db]),
    );
    expect(
      fromSnapshot.tables[0]?.columns.map((c) => [c.app, c.db]),
    ).toStrictEqual(fromMetadata.tables[0]?.columns.map((c) => [c.app, c.db]));
  });

  it("emits deterministic row projections, column maps, and RPC bindings via apiVersion: 3 generator", async () => {
    const diagnostics: unknown[] = [];
    const gen = betterSupabaseGenerator({
      policy,
      out: "src/lib/supabase/permdock-bridge.generated.ts",
      databaseTypesImport: "./database.types.ts",
      mapping: {
        tables: { invoice: "public.invoices" },
        functions: { archiveInvoice: "public.archiveInvoice" },
      },
      onDiagnostics: (items) => {
        diagnostics.push(...items);
      },
    });

    expect(gen.apiVersion).toBe(3);
    expect(gen.pure).toBe(true);
    expect(gen.name).toBe("permdock");

    const first = await gen.generate(sampleGeneratorInput);
    const second = await gen.generate(sampleGeneratorInput);

    expect(first).toStrictEqual(second);
    expect(diagnostics).toStrictEqual([]);

    const [file] = first;
    expect(file?.path).toBe("src/lib/supabase/permdock-bridge.generated.ts");
    expect(file?.contents).toContain(
      'import type { Database } from "./database.types.ts";',
    );
    expect(file?.contents).toContain("export type InvoiceRowProjection = {");
    expect(file?.contents).toContain("readonly organizationId: string;");
    expect(file?.contents).toContain("readonly notes: string | null;");
    expect(file?.contents).toContain('organizationId: "organization_id",');
    expect(file?.contents).toContain('organization_id: "organizationId",');
    expect(file?.contents).toContain("export type BetterSupabaseRpcBindings");
    expect(file?.contents).toContain("archiveInvoice");
  });

  it("keeps database.types.ts owned by the existing generator", () => {
    expect(() =>
      betterSupabase({ out: "src/lib/supabase/database.types.ts" }),
    ).toThrow(/database\.types\.ts/u);

    expect(() =>
      betterSupabaseGenerator({ policy, out: "database.types.ts" }),
    ).toThrow(/database\.types\.ts/u);

    const gen = betterSupabaseGenerator({ policy, out: "custom/types.ts" });
    expect(() =>
      gen.generate({
        ...sampleGeneratorInput,
        config: {
          ...sampleGeneratorInput.config,
          databaseTypesOutput: "custom/types.ts",
        },
      }),
    ).toThrow(/custom\/types\.ts/u);
  });

  it("type-checks enum arrays, typed JSON and zero-argument set-returning helpers", () => {
    const cwd = makeTempDir();
    const schema = normalizeSchemaInput(
      {
        schemas: [{ name: "public" }],
        tables: [
          {
            schema: "public",
            name: "invoices",
            columns: [
              {
                name: "payment_states",
                format: "_state",
                is_nullable: true,
                enums: ["paid", "due"],
              },
              {
                name: "history",
                format: "state[]",
                is_nullable: false,
                enums: ["paid", "due"],
              },
              { name: "extra_info", format: "jsonb", is_nullable: true },
            ],
          },
        ],
        functions: [
          {
            schema: "public",
            name: "member_organization_ids",
            args: [],
            return_type: "uuid",
            is_set_returning_function: true,
          },
        ],
      },
      { casing: "camel" },
    );
    const { contents } = emitBetterSupabaseBridge(model, schema, {
      databaseTypesImport: "./database.types",
      mapping: { tables: { invoice: "public.invoices" } },
    });
    writeFileSync(join(cwd, "bridge.ts"), contents);
    writeFileSync(
      join(cwd, "database.types.ts"),
      `
export type Database = {
  public: {
    Tables: { invoices: { Row: { extra_info: { paid: boolean } | null } } };
    Views: {};
  };
};`,
    );
    writeFileSync(
      join(cwd, "consumer.ts"),
      `
import type { MappedResourceRows, BetterSupabaseRpcBindings } from "./bridge";
type Invoice = MappedResourceRows["invoice"];
type Members = BetterSupabaseRpcBindings["memberOrganizationIds"];
const row: Invoice = { paymentStates: ["paid"], history: ["due"], extraInfo: { paid: true } };
const states: Invoice["paymentStates"] = null;
const paid: boolean | undefined = row.extraInfo?.paid;
const args: Members["args"] = {};
const ids: Members["returns"] = ["org-1"];
// @ts-expect-error The column contains an array even when it has one value.
const scalar: Invoice["paymentStates"] = "paid";
// @ts-expect-error Every element must be a declared enum value.
const bad: Invoice["history"] = ["unknown"];
// @ts-expect-error The helper takes no user argument.
const named: Members["args"] = { p_user: "other" };
// @ts-expect-error A set of UUIDs is not a scalar.
const id: Members["returns"] = "org-1";
`,
    );
    const tsc = join(import.meta.dirname, "../../node_modules/.bin/tsc");
    const checked = spawnSync(
      tsc,
      ["--ignoreConfig", "--noEmit", "--strict", "consumer.ts"],
      { cwd, encoding: "utf8" },
    );
    expect(checked).toMatchObject({ status: 0, stdout: "", stderr: "" });
  });

  it("runs offline from snapshot and metadata files and live via injectable postgrest-typegen loader", async () => {
    const cwd = makeTempDir();
    const snapshotPath = "better-supabase.snapshot.json";
    const metadataPath = "postgrest.metadata.json";
    writeFileSync(join(cwd, snapshotPath), JSON.stringify(sampleSnapshot));
    writeFileSync(join(cwd, metadataPath), JSON.stringify(sampleMetadata));

    const ctx = await projectContext(cwd);

    const fromSnapshotPlugin = betterSupabase({
      snapshot: snapshotPath,
      out: "gen/bridge.ts",
      tables: { invoice: "public.invoices" },
    });
    const snapshotTasks = await fromSnapshotPlugin.plan(model, ctx);
    expect(snapshotTasks).toHaveLength(1);
    expect(snapshotTasks[0]?.out).toBe("gen/bridge.ts");

    const [snapshotTask] = snapshotTasks;
    if (snapshotTask === undefined) {
      throw new Error("Expected snapshot task");
    }
    const snapshotFiles = await fromSnapshotPlugin.emit(snapshotTask, model, {
      cwd,
      config: {},
      policy,
    });
    expect(snapshotFiles).toHaveLength(1);
    expect(snapshotFiles[0]?.contents).toContain("InvoiceRowProjection");

    const fromMetadataPlugin = betterSupabase({
      metadata: metadataPath,
      out: "gen/bridge-meta.ts",
      tables: { invoice: "public.invoices" },
    });
    const metaTasks = await fromMetadataPlugin.plan(model, ctx);
    const [metaTask] = metaTasks;
    if (metaTask === undefined) {
      throw new Error("Expected metadata task");
    }
    const metaFiles = await fromMetadataPlugin.emit(metaTask, model, {
      cwd,
      config: {},
      policy,
    });
    expect(metaFiles).toHaveLength(1);
    expect(metaFiles[0]?.contents).toContain("InvoiceRowProjection");

    const livePlugin = betterSupabase({
      live: {
        dbUrl: "postgres://localhost:54322/postgres",
        loader: async () => sampleMetadata,
      },
      out: "gen/bridge-live.ts",
      tables: { invoice: "public.invoices" },
    });
    const liveTasks = await livePlugin.plan(model, ctx);
    const [liveTask] = liveTasks;
    if (liveTask === undefined) {
      throw new Error("Expected live task");
    }
    expect(liveTask.readsDatabase).toBe(true);
    const liveFiles = await livePlugin.emit(liveTask, model, {
      cwd,
      config: {},
      policy,
    });
    expect(liveFiles).toHaveLength(1);
    expect(liveFiles[0]?.contents).toContain("source: live");
  });

  it("reports missing column, nullability, enum, ID type, and RPC overload diagnostics while preserving narrower validators", () => {
    const schemaWithIssues: PostgrestGeneratorMetadata = {
      schemas: [{ name: "public" }],
      types: [
        {
          id: 1,
          schema: "public",
          name: "invoice_status",
          enums: ["draft", "sent", "void"],
        },
      ],
      tables: [
        {
          id: 10,
          schema: "public",
          name: "invoices",
          columns: [
            // ID is integer in DB, string in policy -> BSB_ID_TYPE_MISMATCH
            { name: "id", format: "int4", is_nullable: false },
            { name: "organization_id", format: "uuid", is_nullable: false },
            // customer_email is nullable in DB, non-null in policy -> BSB_NULLABILITY_MISMATCH (error)
            { name: "customer_email", format: "text", is_nullable: true },
            // status enum has 'void' instead of 'paid' -> BSB_ENUM_MISMATCH (error + warning)
            {
              name: "status",
              format: "invoice_status",
              is_nullable: false,
              enums: ["draft", "sent", "void"],
            },
            // notes is NOT NULL in DB, nullable in policy -> BSB_NULLABILITY_MISMATCH (warning)
            { name: "notes", format: "text", is_nullable: false },
            // tag column is missing -> BSB_MISSING_COLUMN (error)
          ],
        },
      ],
      functions: [
        {
          schema: "public",
          name: "archive_invoice",
          args: [{ name: "p_id", format: "int4" }],
          return_type: "bool",
        },
        {
          schema: "public",
          name: "archive_invoice",
          args: [
            { name: "p_id", format: "int4" },
            { name: "p_reason", format: "text" },
          ],
          return_type: "bool",
        },
      ],
    };

    const normalized = normalizeSchemaInput(schemaWithIssues);
    const result = validateBetterSupabaseSchema(model, normalized, {
      tables: { invoice: "public.invoices" },
      functions: {
        archive: "public.archive_invoice",
        missingRpc: "public.does_not_exist",
      },
    });

    const codes = result.diagnostics.map((d) => `${d.code}:${d.severity}`);
    expect(codes).toContain("BSB_ID_TYPE_MISMATCH:error");
    expect(codes).toContain("BSB_MISSING_COLUMN:error");
    expect(codes).toContain("BSB_NULLABILITY_MISMATCH:error");
    expect(codes).toContain("BSB_NULLABILITY_MISMATCH:warning");
    expect(codes).toContain("BSB_ENUM_MISMATCH:error");
    expect(codes).toContain("BSB_ENUM_MISMATCH:warning");
    expect(codes).toContain("BSB_RPC_OVERLOAD:warning");
    expect(codes).toContain("BSB_MISSING_RPC:error");

    // Verify clean schema preserves narrower validators (email, min(5), enum on plain text `tag`) with zero diagnostics.
    const clean = validateBetterSupabaseSchema(
      model,
      normalizeSchemaInput(sampleMetadata),
      { tables: { invoice: "public.invoices" } },
    );
    expect(clean.diagnostics).toStrictEqual([]);
  });

  it("forms no generator cycle with supabase, rls, and supabaseHook plugins", () => {
    const withSupabase = orderPlugins([
      betterSupabase({ metadata: sampleMetadata }),
      supabase(),
    ]);
    expect(withSupabase.map((p) => p.name)).toStrictEqual([
      "supabase",
      "betterSupabase",
    ]);

    const withRlsAndHook = orderPlugins([
      betterSupabase({ metadata: sampleMetadata }),
      supabaseHook(),
      rls(),
    ]);
    expect(withRlsAndHook.map((p) => p.name)).toStrictEqual([
      "rls",
      "supabaseHook",
      "betterSupabase",
    ]);
  });

  it("throws in strict mode when validation produces error diagnostics", () => {
    const gen = betterSupabaseGenerator({
      policy,
      mapping: { tables: { invoice: "public.missing_table" } },
      strict: true,
    });
    expect(() => gen.generate(sampleGeneratorInput)).toThrow(
      /BSB_MISSING_TABLE/u,
    );
  });

  it("produces byte-identical output regardless of input table and column ordering", () => {
    const reversed: PostgrestGeneratorMetadata = {
      ...sampleMetadata,
      tables: sampleMetadata.tables.map((t) => ({
        ...t,
        columns: [...(t.columns ?? [])].toReversed(),
      })),
    };
    const a = emitBetterSupabaseBridge(
      model,
      normalizeSchemaInput(sampleMetadata),
      { mapping: { tables: { invoice: "public.invoices" } } },
    );
    const b = emitBetterSupabaseBridge(model, normalizeSchemaInput(reversed), {
      mapping: { tables: { invoice: "public.invoices" } },
    });
    expect(a.contents).toBe(b.contents);
  });
});
