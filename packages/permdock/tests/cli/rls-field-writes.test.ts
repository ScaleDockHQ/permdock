import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import { generatedTriggers } from "../../src/cli/rls/trigger-notes.ts";
import { rlsGenerate } from "./rls-call.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "./fixtures/field-writes-app");
const TMP = join(HERE, "../../tmp");

const temps: string[] = [];

function appCopy(rls?: Record<string, unknown>): string {
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(join(TMP, "rls-field-writes-"));
  temps.push(dir);
  cpSync(FIXTURE, dir, { recursive: true });
  if (rls !== undefined) {
    writeFileSync(
      join(dir, "permdock.config.ts"),
      `export default ${JSON.stringify({
        permissions: "./src/permissions.ts",
        policy: "./src/policy.ts",
        rls: { dialect: "supabase", scopeTypes: { tenant: "text" }, ...rls },
      })};\n`,
    );
  }
  return dir;
}

async function generate(
  cwd: string,
  flags: readonly string[] = [],
): Promise<{
  readonly code: number;
  readonly sql: string;
  readonly out: string;
}> {
  const result = await rlsGenerate(
    ["--target", "sql", "--out", "rls.sql", ...flags],
    { cwd },
  );
  let sql = "";
  try {
    sql = readFileSync(join(cwd, "rls.sql"), "utf8");
  } catch {
    sql = "";
  }
  return { code: result.code, sql, out: result.stdout + result.stderr };
}

function functionOf(sql: string, name: string): string {
  const start = sql.indexOf(`create or replace function "permdock"."${name}"`);
  return start === -1 ? "" : sql.slice(start, sql.indexOf("\n$$;", start));
}

describe("rls.fieldWrites", () => {
  afterEach(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("writes one trigger per table whose update or create grants carry fields", async () => {
    const { code, sql } = await generate(appCopy());
    expect(code).toBe(0);
    expect(sql).toContain(
      'create trigger "_permdock_field_writes"\n  before update on "public"."employees"',
    );
    expect(sql).toContain(
      'create trigger "_permdock_field_writes"\n  before insert or update on "public"."invoice"',
    );
    expect(sql).toContain(
      'revoke execute on function "permdock"."permdock_invoice_field_writes"() from public, anon, authenticated;',
    );
    expect(
      generatedTriggers(sql).filter(
        (trigger) => trigger.name === "_permdock_field_writes",
      ),
    ).toMatchObject([
      {
        table: "public.employees",
        reason: expect.stringContaining("rls.fieldWrites"),
      },
      {
        table: "public.invoice",
        reason: expect.stringContaining("rls.fieldWrites"),
      },
    ]);
  });

  it("checks only changed restricted columns, with the policies' uncorrelated helper calls", async () => {
    const { sql } = await generate(appCopy());
    const invoice = functionOf(sql, "permdock_invoice_field_writes");
    // Columns every allow covers and no deny lists are never compared.
    expect(invoice).not.toContain(
      "(v_new -> 'paymentReference') is distinct from (v_old",
    );
    expect(invoice).toContain(
      "(v_new -> 'amount') is distinct from (v_old -> 'amount')",
    );
    // One mask for amount and lines, which share it.
    expect(invoice.match(/select coalesce\(/gu)?.length).toBe(2);
    expect(invoice).toContain(
      `"orgId" = any(array(select "permdock".permitted_tenant_ids('invoice.update#1')))`,
    );
    expect(invoice).toContain(`"docstatus" = 1`);
    expect(invoice).toContain("hint = 'field-not-writable'");
    expect(invoice).toContain("errcode = '42501'");
    expect(invoice).toContain(
      "current_user::text = any(array['anon', 'anonymous', 'authenticated'])",
    );
    expect(sql).not.toMatch(/service_role/iu);
  });

  it("splits write grant keys by field set and leaves read keys alone", async () => {
    const { sql } = await generate(appCopy());
    expect(sql).toContain("'invoice.update#1'");
    expect(sql).toContain("'invoice.update#2'");
    expect(sql).not.toContain("'invoice.read#");
  });

  it("moves a field-only deny out of the row policies", async () => {
    const on = await generate(appCopy());
    expect(on.sql).not.toMatch(
      /create policy "invoice_update"\s+on "public"."invoice"\s+as restrictive/u,
    );
    const off = await generate(
      appCopy({ tables: { employee: "employees", invoice: "invoice" } }),
    );
    expect(off.sql).not.toContain("_permdock_field_writes");
    // Without the option the same deny stays a restrictive policy that refuses the whole row.
    expect(off.sql).toContain(
      'create policy "deny_invoice_update"\n  on "public"."invoice"\n  as restrictive',
    );
    expect(on.sql).not.toContain("deny_invoice_update");
  });

  it("turns the triggers on with --field-writes when the config leaves rls.fieldWrites unset", async () => {
    const tables = { employee: "employees", invoice: "invoice" };
    const off = await generate(appCopy({ tables }));
    const on = await generate(appCopy({ tables }), ["--field-writes"]);
    expect(off.code).toBe(0);
    expect(on.code).toBe(0);
    expect(off.sql).not.toContain("_permdock_field_writes");
    expect(on.sql).toContain(
      'create trigger "_permdock_field_writes"\n  before update on "public"."employees"',
    );
  });

  it("tells an insert a client value from the column default", async () => {
    const { sql } = await generate(appCopy());
    expect(sql).toContain(
      'create or replace function "permdock".permdock_column_default(p_table regclass, p_column text)',
    );
    expect(sql).toContain(
      `"permdock".permdock_column_written(tg_relid, 'docstatus', v_new -> 'docstatus')`,
    );
    // The definer reader answers only inside the table's own field-writes trigger.
    expect(sql).toContain(
      `security definer
set search_path = ''
as $$
declare
  v_sequence text;
begin
  -- Only inside the field-writes trigger of p_table: called any other way it
  -- would read currval of a sequence the caller holds no grant on.
  if pg_catalog.pg_trigger_depth() = 0 or not exists (
    select 1 from pg_catalog.pg_trigger t
    where t.tgrelid = p_table and t.tgname = '_permdock_field_writes' and t.tgenabled <> 'D'
  ) then`,
    );
    // A default is run again only when every call in it is safe to repeat.
    expect(sql).toContain(
      `  if not "permdock".permdock_column_default_rerunnable(p_table, p_column) then
    return true;
  end if;`,
    );
    expect(sql).toContain(
      "p.provolatile in ('i', 's')\n            or (p.pronamespace = 'pg_catalog'::regnamespace and p.proname = any (array['clock_timestamp', 'gen_random_uuid', 'now', 'random', 'random_normal', 'statement_timestamp', 'timeofday', 'transaction_timestamp', 'uuidv4', 'uuidv7']))",
    );
  });

  it("gives a refused insert a fresh default where a volatile default hides the client value", async () => {
    const { sql } = await generate(appCopy());
    const invoice = functionOf(sql, "permdock_invoice_field_writes");
    expect(invoice).toContain(
      `if (v_written -> 'docstatus') = 'null'::jsonb then
          new := jsonb_populate_record(new, jsonb_build_object('docstatus', "permdock".permdock_column_default(tg_relid, 'docstatus')));`,
    );
    expect(invoice).toContain(
      "v_column := case when (v_written ->> 'docstatus')::boolean then 'docstatus'",
    );
  });

  it("warns when no grant limits a column", async () => {
    const dir = appCopy();
    writeFileSync(
      join(dir, "src/policy.ts"),
      `import { allow, definePolicy, role } from "permdock";
import { permissions } from "./permissions.ts";
export const policy = definePolicy(permissions, {
  roles: [role("owner", [allow(permissions.invoice.update)], { on: "tenant" })],
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
});
`,
    );
    const { code, sql, out } = await generate(dir);
    expect(code).toBe(0);
    expect(sql).not.toContain("_permdock_field_writes");
    expect(out).toContain(
      "rls.fieldWrites: no update or create grant limits a column",
    );
  });
});
