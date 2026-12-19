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

import type { PermDockConfig } from "../../src/cli/types.ts";

import {
  supabaseHookManifest,
  supabaseHookSql,
} from "../../src/cli/supabase-hook/supabase-hook.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  parseSupabaseManifest,
  subjectFromSupabase,
  supabaseClaims,
  tableMembershipSource,
} from "../../src/supabase/index.ts";
import { policy } from "./fixtures/contact-writes-app/src/policy.ts";
import { rlsGenerate } from "./rls-call.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "./fixtures/contact-writes-app");
const TMP = join(HERE, "../../tmp");

const temps: string[] = [];

function appCopy(rls?: Record<string, unknown>): string {
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(join(TMP, "rls-contact-writes-"));
  temps.push(dir);
  cpSync(FIXTURE, dir, { recursive: true });
  if (rls !== undefined) {
    writeFileSync(
      join(dir, "permdock.config.ts"),
      `export default ${JSON.stringify({
        permissions: "./src/permissions.ts",
        policy: "./src/policy.ts",
        rls: {
          dialect: "supabase",
          scopeTypes: { customer: "text" },
          tables: { booking: "bookings" },
          ...rls,
        },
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

function policyOf(sql: string, name: string): string {
  const start = sql.indexOf(`create policy "${name}"`);
  return start === -1 ? "" : sql.slice(start, sql.indexOf(";", start));
}

describe("rls.contacts.table", () => {
  afterEach(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads the principal_kind claim in jwt mode", async () => {
    const { code, sql, out } = await generate(appCopy(), [
      "--authorize",
      "jwt",
    ]);
    expect(code).toBe(0);
    expect(out).toContain(
      "rls.contacts.table in jwt mode reads the principal_kind claim",
    );
    expect(sql).toContain(
      `create or replace function "permdock".permdock_is_contact()
returns boolean
language sql
stable
set search_path = ''
as $$
  select coalesce(trim(both '"' from ((select auth.jwt()) ->> 'principal_kind')) = 'contact', false)
$$;`,
    );
  });

  it("reads the contacts table with owner rights in database mode", async () => {
    const { code, sql } = await generate(appCopy(), [
      "--authorize",
      "database",
    ]);
    expect(code).toBe(0);
    expect(sql).toContain(`security definer
set search_path = ''
as $$
  select exists (
    select 1 from "public"."portal_users" c
    where c."user_id"::text = (select "permdock".permdock_user_id())::text
  )
$$;`);
  });

  it("writes a restrictive policy per write command that only an allow a contact may use passes", async () => {
    const { sql } = await generate(appCopy(), ["--authorize", "jwt"]);
    const update = policyOf(sql, "bookings_update_contacts");
    expect(update).toContain("as restrictive");
    expect(update).toContain("for update");
    expect(update.replaceAll(/\s+/gu, " ")).toContain(
      'not (select "permdock".permdock_is_contact()) or',
    );
    // The signer role lists contact; the authenticated() grant does not.
    expect(update).toContain("'booking.update");
    expect(update).not.toContain('"user_id" =');
    const remove = policyOf(sql, "bookings_delete_contacts");
    expect(remove).toContain(
      'using (not (select "permdock".permdock_is_contact()))',
    );
    expect(remove).not.toContain("with check");
    expect(sql).not.toContain("bookings_select_contacts");
  });

  it("writes nothing for contacts without a table", async () => {
    const { code, sql } = await generate(appCopy({ contacts: {} }));
    expect(code).toBe(0);
    expect(sql).not.toContain("permdock_is_contact");
    expect(sql).not.toContain('_contacts"');
  });

  it("refuses an unknown contacts key", async () => {
    const { code, out } = await generate(
      appCopy({ contacts: { table: "portal_users", kind: "x" } }),
    );
    expect(code).toBe(2);
    expect(out).toContain("rls.contacts must be an object like");
  });

  it("maps the claim to a contact principal in process", () => {
    const contact = subjectFromSupabase({
      sub: "00000000-0000-4000-8000-000000000001",
      role: "authenticated",
      principal_kind: "contact",
    });
    const user = subjectFromSupabase({
      sub: "00000000-0000-4000-8000-000000000001",
      role: "authenticated",
      principal_kind: "staff",
    });
    expect(contact.principal?.kind).toBe("contact");
    expect(user.principal?.kind).toBe("user");
  });

  it("takes principal_kind as a string in the claims schema", async () => {
    const schema = supabaseClaims();
    const ok = await schema["~standard"].validate({
      principal_kind: "contact",
    });
    const bad = await schema["~standard"].validate({ principal_kind: 1 });
    expect(ok.issues).toBeUndefined();
    expect(bad.issues?.[0]?.path).toStrictEqual(["principal_kind"]);
  });
});

describe("the hook with rls.contacts.table", () => {
  const config = (rls: Record<string, unknown>): PermDockConfig => ({
    rls: { dialect: "supabase", scopeTypes: { customer: "text" }, ...rls },
    supabase: {
      hook: {
        roles: false,
        memberships: [tableMembershipSource({ table: "customer_members" })],
      },
    },
  });
  const scopes = scopeList(policy.scopes);
  const contacts = { table: "portal_users", user: "user_id" };

  it("writes principal_kind before any early return, in both modes", () => {
    for (const authorize of ["jwt", "database"]) {
      const { sql } = supabaseHookSql(scopes, config({ contacts, authorize }));
      expect(sql).toContain(`  claims := claims - 'principal_kind';
  if exists (select 1 from "public"."portal_users" c where c."user_id"::text = uid::text) then
    claims := jsonb_set(claims, '{principal_kind}', to_jsonb('contact'::text));
  end if;`);
      expect(sql.indexOf("'principal_kind'")).toBeLessThan(
        sql.indexOf("return jsonb_set(event"),
      );
    }
  });

  it("grants the invoker hook a read of the table and bumps authz_ver on a change", () => {
    const { sql } = supabaseHookSql(scopes, config({ contacts }));
    expect(sql).toContain(
      'grant select on table "public"."portal_users" to supabase_auth_admin;',
    );
    expect(sql).toContain(
      'create trigger "permdock_authz_version_insert"\n  after insert on "public"."portal_users"',
    );
  });

  it("writes nothing without the table", () => {
    const { sql } = supabaseHookSql(scopes, config({ contacts: {} }));
    expect(sql).not.toContain("principal_kind");
  });

  it("lists permdock_is_contact in the manifest", () => {
    const manifest = supabaseHookManifest(
      scopes,
      config({ contacts }),
      {},
      policy,
    );
    expect(
      manifest.rls.helpers.find((item) => item.name === "permdock_is_contact"),
    ).toStrictEqual({
      name: "permdock_is_contact",
      args: "",
      returns: "boolean",
      execute: ["authenticated"],
    });
    expect(parseSupabaseManifest(manifest)).toStrictEqual(manifest);
  });
});
