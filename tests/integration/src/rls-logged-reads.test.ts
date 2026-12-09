import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { runPipingDbUrl } from "./db-url.ts";
import { defined } from "./support/defined.ts";
import { startPostgres } from "./support/postgres.ts";
import { generateRls } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/logged-reads");

const SETUP = `
create role authenticated nologin;
create role anon nologin;
grant authenticated to tester;
grant usage on schema public to authenticated, anon;
create table public.care_plan (id text primary key, org_id text not null, restricted boolean not null);
insert into public.care_plan values
  ('c1', 'o1', false), ('c2', 'o1', false), ('c3', 'o1', true), ('c4', 'o2', false);
grant select on public.care_plan to authenticated;
`;

type Persona = {
  readonly id: string;
  readonly role: string;
  readonly org: string;
};

const NURSE: Persona = { id: "u-nurse", role: "nurse", org: "o1" };
const CLERK: Persona = { id: "u-clerk", role: "clerk", org: "o1" };
const OFFICER: Persona = { id: "u-officer", role: "officer", org: "o1" };
const OFFICER_O2: Persona = { id: "u-officer-2", role: "officer", org: "o2" };

type AuditRow = {
  readonly subject: string | null;
  readonly actor: string | null;
  readonly tenant: string | null;
  readonly resource: string;
  readonly record_id: string;
  readonly permission: string;
  readonly purpose: string;
  readonly break_glass: boolean;
};

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

describe("logged reads (guc)", () => {
  let db: Postgres | undefined;
  let generated = "";

  beforeAll(async () => {
    generated = await generateRls(FIXTURE, ["--dialect", "guc"]);
    db = await startPostgres([SETUP, generated]);
  }, 120_000);

  afterAll(async () => {
    await db?.stop();
  });

  beforeEach(async () => {
    // The audit is append-only for every role but the retention job; the
    // superuser resets it between cases with the guard's own escape hatch.
    await defined(db).admin.query(
      `begin; set local permdock.read_audit_prune = 'on'; delete from permdock.permdock_read_audit; commit;`,
    );
  });

  function as<T>(
    persona: Persona,
    work: () => Promise<T>,
    extra: Record<string, string> = {},
  ): Promise<T> {
    return defined(db).as(
      {
        role: "authenticated",
        settings: {
          "app.user_id": persona.id,
          "app.tenant_id": persona.org,
          "app.memberships": JSON.stringify([
            { scope: "org", id: persona.org, roles: [persona.role] },
          ]),
          ...extra,
        },
      },
      work,
    );
  }

  /** A read through the function, committed so its audit rows persist. */
  async function read(
    persona: Persona,
    purpose: string | null,
    options: {
      readonly ids?: readonly string[];
      readonly settings?: Record<string, string>;
    } = {},
  ): Promise<readonly string[]> {
    const client = defined(db).tester;
    await client.query("begin");
    try {
      await client.query("set local role authenticated");
      const settings: Record<string, string> = {
        "app.user_id": persona.id,
        "app.tenant_id": persona.org,
        "app.memberships": JSON.stringify([
          { scope: "org", id: persona.org, roles: [persona.role] },
        ]),
        ...options.settings,
      };
      for (const [name, value] of Object.entries(settings)) {
        await client.query(`select set_config($1, $2, true)`, [name, value]);
      }
      const rows = (
        await client.query<{ readonly id: string }>(
          `select id from permdock.permdock_read_care_plan('care_plan.read', $1, $2) order by id`,
          [options.ids ?? null, purpose],
        )
      ).rows.map((row) => row.id);
      await client.query("commit");
      return rows;
    } catch (error) {
      await client.query("rollback");
      throw error;
    }
  }

  async function auditRows(): Promise<readonly AuditRow[]> {
    return (
      await defined(db).admin.query<AuditRow>(
        `select subject, actor, tenant, resource, record_id, permission, purpose, break_glass
         from permdock.permdock_read_audit order by record_id`,
      )
    ).rows;
  }

  it("writes no select policy and refuses a direct select as authenticated", async () => {
    expect(generated).not.toMatch(
      /create policy "[^"]*"\s+on "public"."care_plan"\s+as permissive\s+for select/u,
    );
    expect(generated).not.toMatch(/service_role/iu);
    await expect(
      as(NURSE, () =>
        defined(db).tester.query(`select * from public.care_plan`),
      ),
    ).rejects.toMatchObject({ code: "42501" });
  });

  it("returns the permitted rows for a listed purpose and logs one row per record", async () => {
    expect(await read(NURSE, "treatment")).toStrictEqual(["c1", "c2"]);
    expect(await auditRows()).toStrictEqual(
      ["c1", "c2"].map((id) => ({
        subject: NURSE.id,
        actor: null,
        tenant: "o1",
        resource: "care_plan",
        record_id: id,
        permission: "care_plan.read",
        purpose: "treatment",
        break_glass: false,
      })),
    );
  });

  it("records the actor of a delegated read", async () => {
    await read(NURSE, "treatment", {
      ids: ["c1"],
      settings: { "app.act": JSON.stringify({ sub: "agent-7" }) },
    });
    expect((await auditRows()).map((row) => row.actor)).toStrictEqual([
      "agent-7",
    ]);
  });

  it("narrows to p_ids and logs only the rows it returns", async () => {
    expect(
      await read(NURSE, "treatment", { ids: ["c2", "c3", "c4"] }),
    ).toStrictEqual(["c2"]);
    expect((await auditRows()).map((row) => row.record_id)).toStrictEqual([
      "c2",
    ]);
  });

  it("refuses a purpose the grant does not list, or the resource does not declare, and logs nothing", async () => {
    await expect(read(NURSE, "research")).rejects.toMatchObject({
      code: "42501",
      hint: "purpose",
    });
    await expect(read(NURSE, "marketing")).rejects.toMatchObject({
      code: "42501",
      hint: "purpose",
    });
    await expect(read(NURSE, null)).rejects.toMatchObject({
      code: "42501",
      hint: "purpose",
    });
    // billing is listed by the clerk's grant, not the nurse's: no rows, nothing logged.
    expect(await read(NURSE, "billing")).toStrictEqual([]);
    expect(await read(CLERK, "billing")).toStrictEqual(["c1", "c2"]);
    expect(
      (await auditRows()).map((row) => [row.record_id, row.purpose]),
    ).toStrictEqual([
      ["c1", "billing"],
      ["c2", "billing"],
    ]);
  });

  it("reads restricted rows under a break-glass claim and logs break_glass = true", async () => {
    const session = JSON.stringify({
      v: "1",
      permission: "care_plan.read",
      purpose: "emergency",
      reason: "cardiac arrest",
      expires_at: nowSeconds() + 3600,
    });
    expect(
      await read(NURSE, null, { settings: { "app.break_glass": session } }),
    ).toStrictEqual(["c1", "c2", "c3"]);
    const audit = await auditRows();
    expect(
      audit.map((row) => [row.record_id, row.purpose, row.break_glass]),
    ).toStrictEqual([
      ["c1", "emergency", true],
      ["c2", "emergency", true],
      ["c3", "emergency", true],
    ]);
    await expect(
      read(NURSE, "treatment", { settings: { "app.break_glass": session } }),
    ).rejects.toMatchObject({ code: "42501", hint: "purpose" });
  });

  it("matches permitted_care_plan_rows under the same purpose", async () => {
    const helper = await as(NURSE, async () => {
      await defined(db).tester.query(
        `select set_config('permdock.purpose', 'treatment', true)`,
      );
      return (
        await defined(db).tester.query<{ readonly id: string }>(
          `select r as id from permdock.permitted_care_plan_rows('care_plan.read') r order by 1`,
        )
      ).rows.map((row) => row.id);
    });
    expect(await read(NURSE, "treatment")).toStrictEqual(helper);
  });

  it("lets a tenant's reviewers read only that tenant's audit, and nobody change it", async () => {
    await read(NURSE, "treatment");
    const seen = (persona: Persona) =>
      as(persona, async () =>
        (
          await defined(db).tester.query<{ readonly record_id: string }>(
            `select record_id from permdock.permdock_read_audit order by record_id`,
          )
        ).rows.map((row) => row.record_id),
      );
    expect(await seen(OFFICER)).toStrictEqual(["c1", "c2"]);
    expect(await seen(OFFICER_O2)).toStrictEqual([]);
    expect(await seen(NURSE)).toStrictEqual([]);
    await expect(
      as(OFFICER, () =>
        defined(db).tester.query(`delete from permdock.permdock_read_audit`),
      ),
    ).rejects.toMatchObject({ code: "42501" });
    await expect(
      defined(db).admin.query(
        `update permdock.permdock_read_audit set purpose = 'x'`,
      ),
    ).rejects.toMatchObject({ code: "42501" });
    await expect(
      defined(db).admin.query(`truncate permdock.permdock_read_audit`),
    ).rejects.toMatchObject({ code: "42501" });
  });

  it("prunes rows older than rls.readAudit.retain through the job function only", async () => {
    await read(NURSE, "treatment");
    await defined(db).admin.query(
      `alter table permdock.permdock_read_audit disable trigger permdock_read_audit_append_only;
       update permdock.permdock_read_audit set at = now() - interval '401 days' where record_id = 'c1';
       alter table permdock.permdock_read_audit enable trigger permdock_read_audit_append_only;`,
    );
    await expect(
      as(OFFICER, () =>
        defined(db).tester.query(`select permdock.permdock_read_audit_prune()`),
      ),
    ).rejects.toMatchObject({ code: "42501" });
    const dropped = (
      await defined(db).admin.query<{ readonly n: string }>(
        `select permdock.permdock_read_audit_prune() as n`,
      )
    ).rows[0]?.n;
    expect(dropped).toBe("1");
    expect((await auditRows()).map((row) => row.record_id)).toStrictEqual([
      "c2",
    ]);
  });

  it("rls verify compares the read function with permitted_care_plan_rows and can()", async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-logged-reads-"));
    const fixture = (
      persona: Persona,
      row: {
        readonly id: string;
        readonly org_id: string;
        readonly restricted: boolean;
      },
      purpose: string,
    ) => ({
      subject: {
        id: persona.id,
        tenant: persona.org,
        memberships: [{ scope: "org", id: persona.org, roles: [persona.role] }],
      },
      row,
      action: "care_plan.read",
      purpose,
    });
    const c1 = { id: "c1", org_id: "o1", restricted: false };
    const c3 = { id: "c3", org_id: "o1", restricted: true };
    const c4 = { id: "c4", org_id: "o2", restricted: false };
    writeFileSync(
      join(dir, "fixtures.json"),
      JSON.stringify([
        fixture(NURSE, c1, "treatment"),
        fixture(NURSE, c1, "billing"),
        fixture(NURSE, c3, "treatment"),
        fixture(NURSE, c4, "treatment"),
        fixture(CLERK, c1, "billing"),
      ]),
    );
    try {
      const result = await runPipingDbUrl(
        [
          "rls",
          "verify",
          "--db-url",
          defined(db).uri,
          "--fixtures",
          join(dir, "fixtures.json"),
          "--dialect",
          "guc",
        ],
        { cwd: FIXTURE },
      );
      expect(`${result.stdout}${result.stderr}`).not.toContain("read-parity");
      expect(result.code).toBe(0);

      // A read function that skips the grants returns rows the helper and
      // can() refuse: verify names each one.
      await defined(db).admin.query(`
        create or replace function permdock.permdock_read_care_plan(p_permission text, p_ids text[], p_purpose text)
        returns setof public.care_plan language sql security definer set search_path = ''
        as $$ select * from public.care_plan $$;`);
      const broken = await runPipingDbUrl(
        [
          "rls",
          "verify",
          "--db-url",
          defined(db).uri,
          "--fixtures",
          join(dir, "fixtures.json"),
          "--dialect",
          "guc",
        ],
        { cwd: FIXTURE },
      );
      expect(broken.code).toBe(1);
      expect(broken.stdout).toContain(
        "[read-parity:care_plan.read:u-nurse/c4/treatment]",
      );
      expect(broken.stdout).toContain(
        "permdock_read_care_plan returned the row, permitted_care_plan_rows does not hold it",
      );
    } finally {
      await defined(db).admin.query(generated);
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
