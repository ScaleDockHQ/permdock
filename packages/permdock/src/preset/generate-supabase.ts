import type { Context, GeneratedFile } from "./generate-shared.ts";

import { fieldsOf, orgField, ownedFile, quote } from "./generate-shared.ts";

/** The membership table the starter schema and `rls.memberships` name. */
const MEMBERS = "org_members";

/** Reserved words a starter table or column may use; they are quoted. */
const RESERVED: ReadonlySet<string> = new Set([
  "group",
  "order",
  "select",
  "table",
  "to",
  "user",
]);

function ident(name: string): string {
  return /^[a-z_][a-z0-9_]*$/u.test(name) && !RESERVED.has(name)
    ? name
    : `"${name.replaceAll('"', '""')}"`;
}

/**
 * The Postgres column of a field: `id` is the uuid key, a field ending in `_id`
 * holds a uuid (an organisation, a user or another row), a number is `double
 * precision`, anything else `text`.
 */
function column(name: string, kind: string): string {
  if (name === "id") {
    return "id uuid primary key default gen_random_uuid()";
  }
  const type = name.endsWith("_id")
    ? "uuid"
    : kind.startsWith("z.number")
      ? "double precision"
      : "text";
  return `${ident(name)} ${type} not null`;
}

function table(name: string, columns: readonly string[], tail = ""): string {
  const qualified = `public.${ident(name)}`;
  return `-- Starter table written by permdock init. Change it freely; the generated
-- policies and the access token hook read the columns named in permdock.config.ts.
create table ${qualified} (
${columns.map((line) => `  ${line}`).join(",\n")}${tail}
);

alter table ${qualified} enable row level security;
`;
}

function at(name: string): string {
  return `supabase/schemas/public/tables/${name}.sql`;
}

/**
 * One file per starter table under `supabase/schemas/public/tables`, the
 * per-schema layout Declarative Schemas 2.0 (pg-delta) reads: the membership
 * table the hook and the RLS helpers read, and one table per resource with the
 * columns the permissions name. `init` keeps a file that already exists.
 */
export function supabaseTables(ctx: Context): GeneratedFile[] {
  const members = ctx.has("tenancy")
    ? [
        ownedFile(
          at(MEMBERS),
          table(MEMBERS, [
            `${orgField(ctx.preset)} uuid not null`,
            "user_id uuid not null references auth.users (id) on delete cascade",
            "role text not null",
            `primary key (${orgField(ctx.preset)}, user_id)`,
          ]),
        ),
      ]
    : [];
  const resources = ctx.domain.resources.map((resource) =>
    ownedFile(
      at(resource.name),
      table(
        resource.name,
        fieldsOf(ctx, resource).map(([name, kind]) => column(name, kind)),
      ),
    ),
  );
  return [...members, ...resources];
}

/**
 * `permdock.config.ts` for the Supabase backend. The `supabase()` plugin writes
 * the RLS helpers, indexes and policies into the per-schema layout of
 * `supabase/schemas`, the role seeds as a migration, and the access token hook
 * with the `public.permdock_*` wrappers that `postgrestSources(client, { api:
 * {} })` calls through the Data API, which does not expose the `permdock`
 * schema.
 */
export function supabaseConfig(ctx: Context): string {
  const tenancy = ctx.has("tenancy");
  const org = quote(orgField(ctx.preset));
  const memberships = tenancy
    ? `{\n      memberships: {\n        table: ${quote(MEMBERS)},\n        tenant: ${org},\n        user: "user_id",\n        role: "role",\n      },\n    }`
    : "";
  const split = [
    "helpers",
    "seeds",
    "indexes",
    ...(ctx.has("rls") ? ["policies"] : []),
  ];
  const options = [
    `  permissions: "./${ctx.src}/permissions.ts",`,
    `  policy: "./${ctx.src}/policy.ts",`,
    ...(ctx.has("operations")
      ? [`  operations: "./${ctx.src}/operations.ts",`]
      : []),
    `  plugins: [supabase({ seeds: { out: "supabase/migrations/" } })],`,
    "  // public.permdock_subject_for, _members_of and _authz_version_for, which",
    "  // postgrestSources(client, { api: {} }) in permdock.ts calls.",
    "  supabase: { hook: { api: {} } },",
    "  rls: {",
    `    ...supabaseRls(${memberships}),`,
    `    split: [${split.map(quote).join(", ")}],`,
    "  },",
  ];
  return `import { defineConfig } from "permdock/cli";
import { supabase } from "permdock/cli/plugins/supabase";
import { supabaseRls } from "permdock/supabase";

// The files permdock doctor, check and generate read. generate writes the SQL
// into supabase/schemas and supabase/migrations; supabase db schema declarative
// sync turns the schema files into a migration.
export default defineConfig({
${options.join("\n")}
});
`;
}
