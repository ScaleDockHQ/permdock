import { Ajv2020 } from "ajv/dist/2020.js";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { parseSync } from "oxc-parser";
import { describe, expect, it } from "vitest";

import type { AuthorizationProviderOptions } from "../../src/better-supabase/index.ts";

import { authorizationProvider } from "../../src/better-supabase/index.ts";
import {
  betterSupabaseCatalog,
  betterSupabaseManifest,
} from "../../src/testing/fixtures/index.ts";

const ROOT = path.resolve(import.meta.dirname, "../..");
const SOURCE = path.join(ROOT, "src/better-supabase");
const WORKSPACE = path.resolve(ROOT, "../../pnpm-workspace.yaml");
const require = createRequire(path.join(ROOT, "package.json"));

/** An oxc-parser name kind, a string `const enum` member, as a plain string. */
const kindOf = (name: { readonly kind: unknown }): string => String(name.kind);

type Imported = {
  readonly file: string;
  readonly specifier: string;
  readonly name: string;
};

/**
 * Every named import from `better-supabase` or one of its subpaths, types
 * included.
 */
function importsOf(file: string, text: string): readonly Imported[] {
  return parseSync(file, text).module.staticImports.flatMap((entry) => {
    const specifier = entry.moduleRequest.value;
    if (
      specifier !== "better-supabase" &&
      !specifier.startsWith("better-supabase/")
    ) {
      return [];
    }
    return entry.entries.flatMap((item) =>
      kindOf(item.importName) === "Name" && item.importName.name !== null
        ? [{ file, specifier, name: item.importName.name }]
        : [],
    );
  });
}

/** The `types` path of an `exports` entry, through nested conditions. */
function typesPath(entry: unknown): string | undefined {
  if (typeof entry === "string") {
    return entry.endsWith(".d.ts") ? entry : undefined;
  }
  if (entry === null || typeof entry !== "object") {
    return undefined;
  }
  for (const [condition, value] of Object.entries(entry)) {
    if (condition === "types" && typeof value === "string") {
      return value;
    }
    const nested = typesPath(value);
    if (nested !== undefined) {
      return nested;
    }
  }
  return undefined;
}

/**
 * The names a declaration file exports, following `export *` into relative
 * files.
 */
function exportedNames(file: string, seen = new Set<string>()): Set<string> {
  const names = new Set<string>();
  if (seen.has(file) || !existsSync(file)) {
    return names;
  }
  seen.add(file);
  const record = parseSync(file, readFileSync(file, "utf8")).module;
  for (const statement of record.staticExports) {
    for (const entry of statement.entries) {
      if (
        kindOf(entry.exportName) === "Name" &&
        entry.exportName.name !== null
      ) {
        names.add(entry.exportName.name);
      }
      const from = entry.moduleRequest?.value;
      if (
        kindOf(entry.importName) === "AllButDefault" &&
        from?.startsWith(".") === true
      ) {
        const target = path.join(
          path.dirname(file),
          from.replace(/\.js$/u, ".d.ts"),
        );
        for (const name of exportedNames(target, seen)) {
          names.add(name);
        }
      }
    }
  }
  return names;
}

/**
 * The imports whose name the package at `root` does not export from that
 * specifier.
 */
function missingImports(
  imports: readonly Imported[],
  root: string,
): readonly string[] {
  const manifest: unknown = JSON.parse(
    readFileSync(path.join(root, "package.json"), "utf8"),
  );
  const exportsMap =
    manifest !== null && typeof manifest === "object" && "exports" in manifest
      ? manifest.exports
      : undefined;
  const cache = new Map<string, Set<string>>();
  return imports.flatMap((item) => {
    const subpath =
      item.specifier === "better-supabase"
        ? "."
        : `.${item.specifier.slice("better-supabase".length)}`;
    let names = cache.get(subpath);
    if (names === undefined) {
      const entry =
        exportsMap !== null && typeof exportsMap === "object"
          ? Object.entries(exportsMap).find(([key]) => key === subpath)?.[1]
          : undefined;
      const types = typesPath(entry);
      names =
        types === undefined ? new Set() : exportedNames(path.join(root, types));
      cache.set(subpath, names);
    }
    return names.has(item.name)
      ? []
      : [`${item.file}: ${item.name} from ${item.specifier}`];
  });
}

/** The lowest version the `better-supabase` peer range accepts. */
function peerFloor(): string | undefined {
  return /^\s+better-supabase: ">=([^\s"]+)/mu.exec(
    readFileSync(WORKSPACE, "utf8"),
  )?.[1];
}

/**
 * The installed package the check reads: `better-supabase-floor`, an alias
 * pinned to the lowest version of the peer range, so the check holds after the
 * `better-supabase` dev dependency moves on.
 */
function floorRoot(): string {
  return path.dirname(require.resolve("better-supabase-floor/package.json"));
}

/**
 * better-supabase's own JSON Schema of `better-supabase.config.*` from the
 * installed package `name`, compiled: `better-supabase/schemas/config.json`, or
 * `config-v1.json` before 0.128.0. The schema is rendered from the valibot
 * schema the better-supabase CLI validates the config with, so a key it does
 * not list fails here as it fails there.
 */
function configValidator(name: string) {
  const schemas = path.join(
    path.dirname(require.resolve(`${name}/package.json`)),
    "schemas",
  );
  const current = path.join(schemas, "config.json");
  const schema: unknown = JSON.parse(
    readFileSync(
      existsSync(current) ? current : path.join(schemas, "config-v1.json"),
      "utf8",
    ),
  );
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  // SAFETY: the file is a JSON Schema object; ajv rejects anything else when it compiles it.
  return ajv.compile(schema as Record<string, unknown>);
}

/** The errors of `{ auth: { authorization: provider } }`, as `path: message`. */
function configErrors(name: string, provider: unknown): readonly string[] {
  const validate = configValidator(name);
  validate({ auth: { authorization: provider } });
  return (validate.errors ?? []).map(
    (error) =>
      `${error.instancePath}: ${error.message ?? ""}${
        "additionalProperty" in error.params
          ? ` (${String(error.params["additionalProperty"])})`
          : ""
      }`,
  );
}

const EXAMPLE = path.resolve(ROOT, "../../apps/examples/next-better-supabase");

/** Every option that fills an optional provider field, on. */
const everyField = {
  rowHelpers: true,
  tables: true,
  widened: true,
  sharedFunctions: true,
  tenantFilters: true,
  roleIn: true,
  portalSubjects: true,
  personas: "roles",
  subject: true,
  isApproverMany: true,
  requestApprovers: true,
  doctor: { cwd: "packages/identity" },
} as const satisfies Partial<AuthorizationProviderOptions>;

const providers = [
  [
    "the example",
    authorizationProvider({
      manifest: readFileSync(
        path.join(EXAMPLE, "permdock.manifest.json"),
        "utf8",
      ),
      catalog: JSON.parse(
        readFileSync(path.join(EXAMPLE, "permissions.catalog.json"), "utf8"),
      ),
      ...everyField,
    }),
  ],
  [
    "the fixture",
    authorizationProvider({
      manifest: {
        ...betterSupabaseManifest,
        rls: {
          ...betterSupabaseManifest.rls,
          tokenScopes: true,
          tokenScopeClients: {
            "fixture-partner": ["mcp:read"],
            "fixture-admin": true,
          },
          plans: {
            table: "public.subscriptions",
            tenant: "organization_id",
            plan: "plan",
            function: "tenants_with_plan",
          },
          fieldWrites: [{ table: "public.invoices", columns: ["total"] }],
          fieldViews: [
            { table: "public.employees", view: "public.employees_visible" },
          ],
          loggedReads: [
            {
              table: "public.care_plans",
              resource: "care_plan",
              function: "permdock.permdock_read_care_plan",
              permissions: ["care_plan.read"],
            },
          ],
        },
      },
      catalog: {
        ...betterSupabaseCatalog,
        oauthScopes: [{ scope: "mcp:read", permissions: ["quotes.read"] }],
      },
      ...everyField,
    }),
  ],
] as const;

const sources = readdirSync(SOURCE)
  .filter((file) => file.endsWith(".ts"))
  .map((file) => ({
    file: `src/better-supabase/${file}`,
    text: readFileSync(path.join(SOURCE, file), "utf8"),
  }));

describe("better-supabase peer floor", () => {
  it("declares a 0.121 floor and installs it as better-supabase-floor", () => {
    expect(peerFloor()).toBe("0.121.0");
    const floor: unknown = JSON.parse(
      readFileSync(path.join(floorRoot(), "package.json"), "utf8"),
    );
    expect(floor).toMatchObject({ version: peerFloor() });
  });

  it("emits the fields that set the floor", () => {
    const [, provider] = providers[0];
    expect(provider.functions).toHaveProperty("idsReaching");
    expect(provider.versions).toHaveProperty("bump");
    expect(provider.tenantIdSets).toBeDefined();
    expect(provider.doctor).toHaveProperty("cwd", "packages/identity");
    const [, fixture] = providers[1];
    expect(fixture.functions).toHaveProperty("tenantsWithPlan");
    expect(fixture.fieldWrites).toBeDefined();
    expect(fixture.fieldViews).toBeDefined();
    expect(fixture.readLogged).toBeDefined();
    expect(fixture.delegation?.clients).toStrictEqual({
      "*": ["mcp:read"],
      "fixture-partner": ["mcp:read"],
      "fixture-admin": true,
    });
  });

  it.each(["better-supabase-floor", "better-supabase"])(
    "%s's config schema accepts every provider field",
    (name) => {
      for (const [, provider] of providers) {
        expect(configErrors(name, provider)).toStrictEqual([]);
      }
    },
  );

  it("reports a provider field the config schema does not list", () => {
    const [, provider] = providers[0];
    expect(
      configErrors("better-supabase-floor", {
        ...provider,
        functions: { ...provider.functions, notASlot: "(select true)" },
      }),
    ).toStrictEqual([
      "/auth/authorization/functions: must NOT have additional properties (notASlot)",
    ]);
  });

  it("takes the slot types from better-supabase/contract", () => {
    const imports = sources.flatMap(({ file, text }) => importsOf(file, text));
    expect(
      imports
        .filter((item) =>
          /^better-supabase\/(?:config|storage|realtime|mcp)$/u.test(
            item.specifier,
          ),
        )
        .map((item) => `${item.file}: ${item.name} from ${item.specifier}`),
    ).toStrictEqual([]);
  });

  it("imports only names the lowest peer version exports", () => {
    const imports = sources.flatMap(({ file, text }) => importsOf(file, text));
    expect(imports.length).toBeGreaterThan(0);
    expect(missingImports(imports, floorRoot())).toStrictEqual([]);
  });

  it("reports a name the peer does not export", () => {
    const imports = importsOf(
      "fixture.ts",
      `import type { AuthorizationProvider, NotInBetterSupabase } from "better-supabase/config";
import { gone } from "better-supabase/no-such-entry";`,
    );
    expect(missingImports(imports, floorRoot())).toStrictEqual([
      "fixture.ts: NotInBetterSupabase from better-supabase/config",
      "fixture.ts: gone from better-supabase/no-such-entry",
    ]);
  });
});
