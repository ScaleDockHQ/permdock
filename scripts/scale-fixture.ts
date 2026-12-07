import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

/**
 * A synthetic project the size of the largest known PermDock app: 537 tables in
 * 537 schema files, 904 migrations, 53 MB of SQL with about 750 policies, and
 * 2,000 source files. `scripts/generate-perf.ts` writes it into a fixture copy
 * and times `generate` and `doctor` over it. Every run writes the same bytes;
 * nothing of it is committed.
 */
export const SCALE = { tables: 537, migrations: 904, sources: 2000 } as const;

const DOMAINS = [
  "crm",
  "work",
  "people",
  "commerce",
  "catalog",
  "tenant",
  "identity",
  "automation",
] as const;

function pad(value: number): string {
  return String(value).padStart(4, "0");
}

function table(index: number): string {
  return `scale_t${pad(index)}`;
}

const COLUMNS = [
  "name text not null",
  "status text not null default 'open'",
  "description text",
  "amount numeric(12, 2)",
  "quantity integer not null default 0",
  "due_on date",
  "owner_id uuid",
  "parent_id uuid",
  "metadata jsonb not null default '{}'::jsonb",
  "tags text[] not null default '{}'",
  "archived_at timestamptz",
  "created_at timestamptz not null default now()",
  "updated_at timestamptz not null default now()",
] as const;

/** A trigger body that compares each column, to reach the size of real ones. */
function touchBody(name: string, lines: number): string {
  const out: string[] = [];
  for (let line = 0; line < lines; line += 1) {
    const column = ["name", "status", "description", "amount", "quantity"][
      line % 5
    ];
    out.push(
      `  if new.${column} is distinct from old.${column} then`,
      `    perform pg_notify('${name}_${String(line)}', json_build_object('id', new.id, 'column', '${column}', 'step', ${String(line)})::text);`,
      "  end if;",
    );
  }
  return out.join("\n");
}

function schemaFile(index: number): string {
  const name = table(index);
  const read = `(organization_id in (select permdock.permitted_organization_ids('scale.read')))`;
  const update = `(organization_id in (select permdock.permitted_organization_ids('scale.write')))`;
  const parts = [
    `create table if not exists public.${name} (`,
    "  id uuid primary key default gen_random_uuid(),",
    "  organization_id uuid not null,",
    COLUMNS.map((column) => `  ${column}`).join(",\n"),
    ");",
    "",
    `alter table public.${name} enable row level security;`,
    "",
    `create index if not exists ${name}_organization_id_idx on public.${name} (organization_id);`,
    "",
    `create policy "${name} read" on public.${name} for select to authenticated using ${read};`,
    "",
  ];
  if (index % 5 === 0) {
    parts.push(
      `create policy "${name} write" on public.${name} for all to authenticated using ${update} with check ${update};`,
      "",
    );
  }
  parts.push(
    `create or replace function public.${name}_touch() returns trigger language plpgsql security invoker set search_path = '' as $$`,
    "begin",
    "  new.updated_at := now();",
    touchBody(name, 85),
    "  return new;",
    "end;",
    "$$;",
    "",
    `create trigger ${name}_touch before update on public.${name} for each row execute function public.${name}_touch();`,
    "",
    `comment on table public.${name} is 'Synthetic table ${String(index)} of the PermDock scale fixture.';`,
    "",
    `grant select, insert, update, delete on public.${name} to authenticated;`,
    "",
  );
  return parts.join("\n");
}

function migrationFile(index: number): string {
  const name = table(index % SCALE.tables);
  const parts = [
    `alter table public.${name} add column if not exists note_${pad(index)} text;`,
    "",
    `create or replace function public.scale_m${pad(index)}_report(p_organization uuid) returns table (id uuid, total numeric) language plpgsql stable security invoker set search_path = '' as $$`,
    "begin",
  ];
  for (let step = 0; step < 125; step += 1) {
    parts.push(
      `  if p_organization is null then raise exception 'scale_m${pad(index)} step ${String(step)} needs an organization'; end if;`,
      `  return query select t.id, coalesce(sum(t.amount), 0) from public.${name} as t where t.organization_id = p_organization and t.quantity > ${String(step)} group by t.id;`,
    );
  }
  parts.push("end;", "$$;", "");
  const rows: string[] = [];
  for (let row = 0; row < 330; row += 1) {
    rows.push(
      `  ('${pad(index)}-${pad(row)}', 'Label ${String(row)} of migration ${String(index)}', ${String(row % 7)})`,
    );
  }
  parts.push(
    "insert into public.scale_lookup (code, label, rank) values",
    rows.join(",\n"),
    "on conflict (code) do nothing;",
    "",
  );
  if (index % 7 === 0) {
    parts.push(
      `drop policy if exists "${name} read" on public.${name};`,
      `create policy "${name} read" on public.${name} for select to authenticated using (organization_id in (select permdock.permitted_organization_ids('scale.read')));`,
      "",
    );
  }
  return parts.join("\n");
}

/**
 * Twenty sources per folder, so a client file and the module it imports share
 * one.
 */
function folder(index: number): number {
  return Math.floor(index / 20);
}

function sourceFile(index: number): string {
  const feature = `feature${String(folder(index))}`;
  switch (index % 4) {
    case 0:
      return [
        '"use server";',
        "",
        `import { tenantAction } from "../../lib/actions";`,
        "",
        `async function authorize${String(index)}(id: string) {`,
        `  return tenantAction(id);`,
        "}",
        "",
        `export async function update${String(index)}(id: string) {`,
        `  await authorize${String(index)}(id);`,
        `  return { id, feature: "${feature}" };`,
        "}",
        "",
        `export async function remove${String(index)}(id: string) {`,
        `  return { id, removed: true };`,
        "}",
        "",
      ].join("\n");
    case 1:
      return [
        '"use client";',
        "",
        `import { format${String(index + 1)} } from "./format-${String(index + 1)}";`,
        "",
        `export function Row${String(index)}(props: { readonly id: string }) {`,
        `  return format${String(index + 1)}(props.id);`,
        "}",
        "",
      ].join("\n");
    default:
      return [
        `export function format${String(index)}(id: string): string {`,
        `  return \`${feature}:\${id}\`;`,
        "}",
        "",
      ].join("\n");
  }
}

function write(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

/** Writes the schema, migrations and sources into `cwd`; returns the SQL bytes. */
export function writeScaleProject(cwd: string): number {
  let bytes = 0;
  const sql = (path: string, text: string): void => {
    bytes += Buffer.byteLength(text);
    write(join(cwd, "supabase", path), text);
  };
  sql(
    "schemas/public/scale_lookup.sql",
    "create table if not exists public.scale_lookup (code text primary key, label text not null, rank integer not null default 0);\n",
  );
  for (let index = 0; index < SCALE.tables; index += 1) {
    const domain = DOMAINS[index % DOMAINS.length] ?? "public";
    sql(`schemas/${domain}/${table(index)}.sql`, schemaFile(index));
  }
  for (let index = 0; index < SCALE.migrations; index += 1) {
    const day = String(1 + (index % 28)).padStart(2, "0");
    sql(
      `migrations/2026${String(1 + Math.floor(index / 100)).padStart(2, "0")}${day}${pad(index)}00_scale_${pad(index)}.sql`,
      migrationFile(index),
    );
  }
  write(
    join(cwd, "src", "lib", "actions.ts"),
    "export async function tenantAction(id: string): Promise<string> {\n  return id;\n}\n",
  );
  for (let index = 0; index < SCALE.sources; index += 1) {
    const name =
      index % 4 === 0
        ? `actions-${String(index)}.ts`
        : index % 4 === 1
          ? `row-${String(index)}.tsx`
          : `format-${String(index)}.ts`;
    write(
      join(cwd, "src", "features", `f${String(folder(index))}`, name),
      sourceFile(index),
    );
  }
  return bytes;
}
