import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { keyReasons } from "../../src/cli/rls/key-reasons.ts";

import { authorizationProvider } from "../../src/better-supabase/provider.ts";
import { run } from "../../src/cli/core/run.ts";
import { pd128, pd137 } from "../../src/cli/doctor/table-reads.ts";
import {
  configuredTableReads,
  tableReads,
} from "../../src/cli/rls/table-reads.ts";
import { parseSupabaseManifest } from "../../src/supabase/manifest.ts";

const TMP = join(import.meta.dirname, "../../tmp");

const POLICY = `import { allow, definePermissions, definePolicy, resource, role } from "permdock";

export const permissions = definePermissions({
  invoice: resource({
    actions: ["read"],
    relations: { org: { field: "organization_id", memberOf: "organization" } },
  }),
  note: resource({
    actions: ["read"],
    relations: { org: { field: "organization_id", memberOf: "organization" } },
  }),
});

export const policy = definePolicy(permissions, {
  scopes: { organization: { key: "organization_id" } },
  subject: () => null,
  roles: [
    role("member", [
      allow(permissions.invoice.read),
      allow(permissions.note.read),
    ], { on: "organization" }),
  ],
});
`;

const SCHEMA = `create table public.invoices (id uuid primary key, organization_id uuid not null);
alter table public.invoices enable row level security;
create policy invoices_read on public.invoices for select to authenticated
  using (organization_id in (select permdock.permitted_organization_ids_by_permission('invoice.read')));
create policy invoices_session on public.invoices as restrictive for select to authenticated
  using (permdock.permdock_token_current());

create table public.notes (id uuid primary key, organization_id uuid not null);
alter table public.notes enable row level security;
create policy notes_read on public.notes for select to authenticated
  using (organization_id in (select permdock.permitted_organization_ids('note.read')));

create table public.profiles (id uuid primary key, user_id uuid not null);
alter table public.profiles enable row level security;
create policy profiles_read on public.profiles for select to authenticated
  using (user_id = auth.uid());

create table public.audit (id uuid primary key, organization_id uuid not null, hidden boolean);
alter table public.audit enable row level security;
create policy audit_read on public.audit for select to authenticated
  using (organization_id in (select permdock.permitted_organization_ids_by_permission('invoice.read')));
create policy audit_hidden on public.audit as restrictive for select to authenticated
  using (not hidden);

create table public.logs (id uuid primary key);
`;

/**
 * `POLICY` with a deny of `note.read`, which keeps `public.notes` a `row`
 * table.
 */
const BLOCKED_POLICY = POLICY.replace(
  "allow, definePermissions",
  "allow, deny, definePermissions",
).replace(
  "  ],\n});",
  '    role("blocked", [deny(permissions.note.read)], { on: "organization" }),\n  ],\n});',
);

const dirs: string[] = [];

function project(): string {
  mkdirSync(TMP, { recursive: true });
  const cwd = mkdtempSync(join(TMP, "table-reads-"));
  dirs.push(cwd);
  mkdirSync(join(cwd, "supabase/schemas"), { recursive: true });
  writeFileSync(join(cwd, "supabase/schemas/app.sql"), SCHEMA);
  writeFileSync(join(cwd, "policy.ts"), POLICY);
  writeFileSync(
    join(cwd, "permdock.config.ts"),
    `export default { policy: "./policy.ts", rls: { dialect: "supabase", authorize: "database", memberships: { scopes: { organization: { table: "memberships", user: "user_id", role: "role", columns: { organization: "organization_id" } } } } } };\n`,
  );
  return cwd;
}

function reads(cwd: string): ReturnType<typeof tableReads> {
  return tableReads({
    cwd,
    config: { rls: { dialect: "supabase" } },
    schema: "permdock",
    root: "organization",
  });
}

describe(tableReads, () => {
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("marks a table tenant only for the by-permission tenant form", async () => {
    expect(await reads(project())).toStrictEqual([
      {
        table: "public.audit",
        share: "row",
        permissions: ["invoice.read"],
        rules: ["restrictive"],
        reason:
          "restrictive policy audit_hidden in supabase/schemas/app.sql reads column hidden, so the rows it hides differ per row, not per tenant",
      },
      {
        table: "public.invoices",
        share: "tenant",
        column: "organization_id",
        permissions: ["invoice.read"],
      },
      {
        table: "public.logs",
        share: "row",
        rules: ["unknown"],
        reason: expect.stringContaining(
          "no policy or enable row level security statement",
        ),
      },
      { table: "public.notes", share: "row", rules: ["form"] },
      {
        table: "public.profiles",
        share: "row",
        rules: ["owner"],
        reason:
          "policy profiles_read in supabase/schemas/app.sql is an owner rule: it calls auth.uid() and reads column user_id, so a row is read by the user it names, not by a tenant grant",
      },
    ]);
  });

  it("names what blocks a form policy and which keys widen a row table", async () => {
    const cwd = project();
    writeFileSync(
      join(cwd, "supabase/schemas/more.sql"),
      `create table public.blocked (id uuid primary key, organization_id uuid not null, owner_id uuid);
alter table public.blocked enable row level security;
create policy blocked_read on public.blocked for select to authenticated, anon
  using (organization_id in (select permdock.permitted_organization_ids('note.read')));
create policy blocked_extra on public.blocked for select to authenticated
  using (owner_id = auth.uid());

create table public.wide (id uuid primary key, organization_id uuid not null, owner_id uuid);
alter table public.wide enable row level security;
create policy wide_read on public.wide for select to authenticated
  using (owner_id = auth.uid() or organization_id in (select permdock.permitted_organization_ids_by_permission('invoice.read')));

create table public.narrow (id uuid primary key, organization_id uuid not null, owner_id uuid);
alter table public.narrow enable row level security;
create policy narrow_read on public.narrow for select to authenticated
  using (owner_id = auth.uid());
create policy narrow_org on public.narrow for select to authenticated
  using (organization_id in (select permdock.permitted_organization_ids_by_permission('note.read')));
create policy narrow_hidden on public.narrow as restrictive for select to authenticated
  using (owner_id is not null);
`,
    );
    mkdirSync(join(cwd, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(cwd, "supabase/migrations/20260101000000_notes.sql"),
      `create table public.migrated (id uuid primary key, organization_id uuid not null);
alter table public.migrated enable row level security;
create policy migrated_read on public.migrated for select to authenticated
  using (organization_id in (select permdock.permitted_organization_ids('note.read')));
`,
    );
    const tables = await reads(cwd);
    const by = (name: string) => tables.find((read) => read.table === name);
    const blocked = by("public.blocked")?.reason ?? "";
    expect(blocked).toContain(
      "applies to authenticated, anon, not authenticated alone",
    );
    expect(blocked).toContain(
      "blocked_extra also applies to select on the table",
    );
    expect(by("public.migrated")?.reason).toContain("is a migration");
    expect(by("public.wide")).toMatchObject({
      share: "row",
      column: "organization_id",
      tenantFor: ["invoice.read"],
      rules: ["owner"],
    });
    expect(by("public.wide")?.reason).toContain("is an owner rule");
    expect(by("public.narrow")?.tenantFor).toBeUndefined();
    expect(by("public.narrow")?.reason).toContain(
      "restrictive policy narrow_hidden",
    );
  });

  it("prints a pass or every reason a function is not shared", async () => {
    const cwd = project();
    writeFileSync(
      join(cwd, "supabase/schemas/fn.sql"),
      `create function public.a_payload() returns numeric language sql stable as $$ select count(*) from public.invoices $$;
create function public.b_payload() returns numeric language sql stable as $$ select count(*) from public.profiles $$;
create function public.c_payload() returns numeric language sql as $$ select count(*) from public.invoices $$;
create function public.d_payload() returns numeric language sql stable as $$ select auth.uid()::text::numeric from public.invoices $$;
create function public.other() returns numeric language sql stable as $$ select count(*) from public.invoices $$;
`,
    );
    const result = await run(
      ["supabase", "inspect", "--functions", "public.*_payload", "--json"],
      { cwd },
    );
    expect(result.code).toBe(0);
    const { data } = JSON.parse(result.stdout);
    expect(data.passed).toBe(1);
    const reasons = Object.fromEntries(
      data.functions.map((entry: { function: string; reasons: string[] }) => [
        entry.function,
        entry.reasons.join(" | "),
      ]),
    );
    expect(Object.keys(reasons)).toStrictEqual([
      "public.a_payload",
      "public.b_payload",
      "public.c_payload",
      "public.d_payload",
    ]);
    expect(reasons["public.a_payload"]).toBe("");
    expect(reasons["public.b_payload"]).toContain(
      "it reads public.profiles, a row table (rule owner)",
    );
    expect(reasons["public.c_payload"]).toContain("volatile");
    expect(reasons["public.d_payload"]).toContain(
      "it reads the caller through auth.uid()",
    );
  });

  it("drops a table a later migration drops and follows a rename", async () => {
    const cwd = project();
    mkdirSync(join(cwd, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(cwd, "supabase/migrations/20260101000000_old.sql"),
      `create table public.gone (id uuid primary key, organization_id uuid not null);
create table public.before_rename (id uuid primary key, organization_id uuid not null);
alter table public.before_rename enable row level security;
create policy br_read on public.before_rename for select to authenticated
  using (organization_id in (select permdock.permitted_organization_ids_by_permission('invoice.read')));
`,
    );
    writeFileSync(
      join(cwd, "supabase/migrations/20260102000000_later.sql"),
      `drop table public.gone;
alter table public.before_rename rename to after_rename;
`,
    );
    const tables = (await reads(cwd)).map((read) => read.table);
    expect(tables).not.toContain("public.gone");
    expect(tables).not.toContain("public.before_rename");
    expect(tables).toContain("public.after_rename");
  });

  it("says which grant keeps a form table off the tag, in the codemod, the report and explain", async () => {
    const cwd = project();
    writeFileSync(join(cwd, "policy.ts"), BLOCKED_POLICY);
    const reason = "key note.read: role blocked on organization denies it";
    const read = (
      await configuredTableReads(cwd, {
        policy: "./policy.ts",
        rls: { dialect: "supabase" },
      })
    ).find((item) => item.table === "public.notes");
    expect(read).toMatchObject({
      rules: ["form"],
      reason: expect.stringContaining(reason),
    });
    const check = await run(["codemod", "bsb-access-tags", "--check"], { cwd });
    expect(check.code).toBe(0);
    expect(check.stdout).toContain(`kept public.notes notes_read: ${reason}`);
    const report = await run(["rls", "report", "--json"], { cwd });
    const counted = JSON.parse(report.stdout).data.tableReads;
    expect(counted).toMatchObject({
      tenant: 1,
      row: 4,
      byRule: { form: 1, owner: 1, restrictive: 1, unknown: 1 },
    });
    const text = await run(["rls", "report"], { cwd });
    expect(text.stdout).toContain("table reads: 1 tenant, 4 row (form 1,");
    expect(text.stdout).toContain(`public.notes: form; ${reason}`);
    const explain = await run(["rls", "explain"], { cwd });
    expect(explain.stdout).toContain(`public.notes: form; ${reason}`);
  });

  it.each([
    [
      "= any(array(select ...))",
      "organization_id = any(array(select permdock.permitted_organization_ids_by_permission('invoice.read')))",
      "organization_id = any(array(select permdock.permitted_organization_ids('note.read')))",
    ],
    [
      "= any (select ...)",
      "organization_id = any (select permdock.permitted_organization_ids_by_permission('invoice.read'))",
      "organization_id = any((select permdock.permitted_organization_id_array('note.read'))::uuid[])",
    ],
  ])(
    "reads the tenant form written as %s like the in form",
    async (_form, invoices, notes) => {
      const cwd = project();
      const file = join(cwd, "supabase/schemas/app.sql");
      writeFileSync(
        file,
        SCHEMA.replace(
          "organization_id in (select permdock.permitted_organization_ids_by_permission('invoice.read'))",
          invoices,
        ).replace(
          "organization_id in (select permdock.permitted_organization_ids('note.read'))",
          notes,
        ),
      );
      const config = {
        policy: "./policy.ts",
        rls: { dialect: "supabase" },
      } as const;
      const found = await configuredTableReads(cwd, config);
      expect(
        found.filter(
          (read) =>
            read.table === "public.invoices" || read.table === "public.notes",
        ),
      ).toStrictEqual([
        {
          table: "public.invoices",
          share: "tenant",
          column: "organization_id",
          permissions: ["invoice.read"],
        },
        {
          table: "public.notes",
          share: "tenant",
          column: "organization_id",
          permissions: ["note.read"],
        },
      ]);
    },
  );

  it("moves a plain-form table to tenant after codemod bsb-access-tags", async () => {
    const cwd = project();
    const moved = await run(["codemod", "bsb-access-tags", "--force"], { cwd });
    expect(moved.code).toBe(0);
    expect(
      (await reads(cwd)).find((read) => read.table === "public.notes"),
    ).toStrictEqual({
      table: "public.notes",
      share: "tenant",
      column: "organization_id",
      permissions: ["note.read"],
    });
  });

  it("marks a form table tenant when every key it reads is swappable, and PD128 agrees", async () => {
    const cwd = project();
    const config = {
      policy: "./policy.ts",
      rls: { dialect: "supabase" },
    } as const;
    expect(
      (await configuredTableReads(cwd, config)).find(
        (read) => read.table === "public.notes",
      ),
    ).toStrictEqual({
      table: "public.notes",
      share: "tenant",
      column: "organization_id",
      permissions: ["note.read"],
    });
    expect((await run(["supabase", "inspect", "--out"], { cwd })).code).toBe(0);
    const manifest = parseSupabaseManifest(
      JSON.parse(readFileSync(join(cwd, "permdock.manifest.json"), "utf8")),
    );
    expect(
      manifest.rls.tableReads?.find((read) => read.table === "public.notes"),
    ).toMatchObject({ share: "tenant", permissions: ["note.read"] });
    // SAFETY: the project's policy.ts exports the policy built from POLICY.
    const { policy } = (await import(join(cwd, "policy.ts"))) as {
      readonly policy: Parameters<typeof keyReasons>[1];
    };
    expect(
      await pd128({ cwd, config, policy: () => Promise.resolve(policy) }),
    ).toStrictEqual([]);

    // A deny makes the plain helper differ from the by-permission one.
    writeFileSync(join(cwd, "policy.ts"), BLOCKED_POLICY);
    // SAFETY: the rewritten policy.ts exports the policy built from BLOCKED_POLICY.
    const blocked = (await import(`${join(cwd, "policy.ts")}?blocked`)) as {
      readonly policy: Parameters<typeof keyReasons>[1];
    };
    expect(
      await pd128({
        cwd,
        config,
        policy: () => Promise.resolve(blocked.policy),
      }),
    ).toStrictEqual([
      expect.objectContaining({
        code: "PD128",
        target: "permdock.manifest.json:rls.tableReads:public.notes",
      }),
    ]);
  });

  it("is written into the manifest, read by the provider and checked by PD128", async () => {
    const cwd = project();
    writeFileSync(join(cwd, "policy.ts"), BLOCKED_POLICY);
    const inspected = await run(["supabase", "inspect", "--out"], { cwd });
    expect(inspected.code).toBe(0);
    const path = join(cwd, "permdock.manifest.json");
    const manifest = parseSupabaseManifest(
      JSON.parse(readFileSync(path, "utf8")),
    );
    expect(manifest.rls.tableReads?.map(({ table }) => table)).toStrictEqual(
      (await reads(cwd)).map(({ table }) => table),
    );
    expect(
      authorizationProvider({
        manifest,
        tables: true,
        catalog: {
          $schema: "https://permdock.com/schemas/catalog-v2.json",
          version: 2,
          generatedAt: "2026-01-01T00:00:00Z",
          generator: "test",
          resources: {},
          permissions: [],
        },
      }).tables?.["public.invoices"],
    ).toStrictEqual({ share: "tenant", permissions: ["invoice.read"] });
    expect(await pd128({ cwd, config: {} })).toStrictEqual([]);

    const edited = {
      ...manifest,
      rls: {
        ...manifest.rls,
        tableReads: manifest.rls.tableReads?.map((read) =>
          read.table === "public.notes"
            ? { table: read.table, share: "tenant", column: "organization_id" }
            : read,
        ),
      },
    };
    writeFileSync(path, JSON.stringify(edited));
    expect(await pd128({ cwd, config: {} })).toStrictEqual([
      expect.objectContaining({
        code: "PD128",
        severity: "error",
        message:
          "permdock.manifest.json marks public.notes share: 'tenant', but its select policies are row-scoped (form)",
      }),
    ]);
  });

  it("writes sharedFunctions and tenantPureHelpers into the manifest and lets PD137 catch a function over a row table", async () => {
    const cwd = project();
    writeFileSync(join(cwd, "policy.ts"), BLOCKED_POLICY);
    writeFileSync(
      join(cwd, "supabase/schemas/fn.sql"),
      `create function public.invoice_total() returns numeric language sql stable as $$ select count(*) from public.invoices $$;
create function public.note_total() returns numeric language sql stable as $$ select count(*) from public.notes $$;
`,
    );
    expect((await run(["supabase", "inspect", "--out"], { cwd })).code).toBe(0);
    const path = join(cwd, "permdock.manifest.json");
    const manifest = parseSupabaseManifest(
      JSON.parse(readFileSync(path, "utf8")),
    );
    expect(manifest.rls.sharedFunctions).toStrictEqual([
      {
        function: "public.invoice_total",
        tables: ["public.invoices"],
        permissions: ["invoice.read"],
      },
    ]);
    expect(
      manifest.rls.tenantPureHelpers?.map((helper) => helper.name),
    ).toStrictEqual([
      "permdock.permdock_organization_has",
      "permdock.permitted_organization_permission_keys",
    ]);
    expect(manifest.rls.permissionFilters).toStrictEqual([
      { name: "permdock.permdock_organization_has_active", keyPosition: 0 },
      {
        name: "permdock.permitted_organization_permission_keys_active",
        keyPosition: 0,
      },
    ]);
    expect(await pd137({ cwd, config: {} })).toStrictEqual([]);
    expect(authorizationProvider({ manifest }).permissionFilters).toStrictEqual(
      {
        "permdock.permdock_organization_has_active": { keyArgument: 0 },
        "permdock.permitted_organization_permission_keys_active": {
          keyArgument: 0,
        },
        "permdock.permdock_organization_has": {
          keyArgument: 0,
          tenantArgument: 1,
        },
        "permdock.permitted_organization_permission_keys": {
          keyArgument: 1,
          tenantArgument: 0,
        },
      },
    );
    expect(
      authorizationProvider({ manifest, tenantFilters: false })
        .permissionFilters,
    ).not.toHaveProperty(["permdock.permdock_organization_has"]);
    // The id-set helper spans the caller's tenants, so it goes to
    // tenantIdSets, which only BS213 reads, and never to permissionFilters.
    const provider = authorizationProvider({ manifest });
    expect(provider.tenantIdSets).toStrictEqual({
      "permdock.permitted_organization_ids": { args: "text", idType: "uuid" },
    });
    expect(Object.keys(provider.permissionFilters ?? {})).not.toContain(
      "permdock.permitted_organization_ids",
    );
    writeFileSync(
      path,
      JSON.stringify({
        ...manifest,
        rls: {
          ...manifest.rls,
          permissionFilters: [
            { name: "permdock.permdock_organization_has", keyPosition: 0 },
          ],
        },
      }),
    );
    expect(await pd137({ cwd, config: {} })).toStrictEqual([
      expect.objectContaining({
        code: "PD137",
        target:
          "permdock.manifest.json:rls.permissionFilters:permdock.permdock_organization_has",
      }),
    ]);
    writeFileSync(path, JSON.stringify(manifest));

    writeFileSync(
      path,
      JSON.stringify({
        ...manifest,
        rls: {
          ...manifest.rls,
          sharedFunctions: [
            ...(manifest.rls.sharedFunctions ?? []),
            {
              function: "public.note_total",
              tables: ["public.notes"],
              permissions: ["note.read"],
            },
          ],
        },
      }),
    );
    expect(await pd137({ cwd, config: {} })).toStrictEqual([
      expect.objectContaining({
        code: "PD137",
        severity: "error",
        message:
          "permdock.manifest.json lists public.note_total in rls.sharedFunctions, but it reads public.notes, which is not a tenant table",
      }),
    ]);
  });

  it("marks bare member_ids, TypeCast keys and pure AND/OR tenant checks as tenant while keeping unsafe forms row", async () => {
    const cwd = project();
    writeFileSync(
      join(cwd, "supabase/schemas/extended.sql"),
      `create table public.member_in (id uuid primary key, organization_id uuid not null);
alter table public.member_in enable row level security;
create policy member_in_read on public.member_in for select to authenticated
  using (organization_id in (select permdock.member_organization_ids()));

create table public.member_any (id uuid primary key, organization_id uuid not null);
alter table public.member_any enable row level security;
create policy member_any_read on public.member_any for select to authenticated
  using (organization_id = any(array(select permdock.member_organization_ids())));

create table public.cast_key (id uuid primary key, organization_id uuid not null);
alter table public.cast_key enable row level security;
create policy cast_key_read on public.cast_key for select to authenticated
  using (organization_id = any(array(select permdock.permitted_organization_ids_by_permission('invoice.read'::text))));

create table public.or_by_perm (id uuid primary key, organization_id uuid not null);
alter table public.or_by_perm enable row level security;
create policy or_by_perm_read on public.or_by_perm for select to authenticated
  using (
    organization_id in (select permdock.permitted_organization_ids_by_permission('invoice.read'))
    or organization_id = any(array(select permdock.permitted_organization_ids_by_permission('note.read'::text)))
  );

create table public.and_plan (id uuid primary key, organization_id uuid not null);
alter table public.and_plan enable row level security;
create policy and_plan_read on public.and_plan for select to authenticated
  using (
    (
      organization_id in (select permdock.permitted_organization_ids_by_permission('invoice.read'))
      or organization_id in (select permdock.member_organization_ids())
    )
    and organization_id = any(array(select permdock.tenants_with_plan('stable'::text)))
  );

create table public.or_plan (id uuid primary key, organization_id uuid not null);
alter table public.or_plan enable row level security;
create policy or_plan_read on public.or_plan for select to authenticated
  using (
    organization_id in (select permdock.permitted_organization_ids_by_permission('invoice.read'))
    or organization_id = any(array(select permdock.tenants_with_plan('stable'::text)))
  );

create table public.and_plain (id uuid primary key, organization_id uuid not null);
alter table public.and_plain enable row level security;
create policy and_plain_read on public.and_plain for select to authenticated
  using (
    organization_id in (select permdock.permitted_organization_ids('invoice.read'::text))
    and organization_id = any(array(select permdock.permitted_organization_ids('note.read')))
  );

create table public.neg_two_cols (id uuid primary key, organization_id uuid not null, other_org_id uuid not null);
alter table public.neg_two_cols enable row level security;
create policy neg_two_cols_read on public.neg_two_cols for select to authenticated
  using (
    organization_id in (select permdock.permitted_organization_ids_by_permission('invoice.read'))
    and other_org_id in (select permdock.member_organization_ids())
  );

create table public.neg_extra_pred (id uuid primary key, organization_id uuid not null, hidden boolean not null);
alter table public.neg_extra_pred enable row level security;
create policy neg_extra_pred_read on public.neg_extra_pred for select to authenticated
  using (
    organization_id in (select permdock.member_organization_ids())
    and not hidden
  );

create table public.neg_not (id uuid primary key, organization_id uuid not null);
alter table public.neg_not enable row level security;
create policy neg_not_read on public.neg_not for select to authenticated
  using (not (organization_id in (select permdock.member_organization_ids())));
`,
    );

    const byTable = (
      list: Awaited<ReturnType<typeof tableReads>>,
      name: string,
    ) => list.find((item) => item.table === name);

    // Without key reasons: by-permission, member_ids/plans combined with a permission key,
    // and TypeCast pass; bare member_ids (0 permission keys) stays row to uphold
    // AuthorizationProvider v1's non-empty permissions contract; plain stays row.
    const plain = await reads(cwd);
    expect(byTable(plain, "public.member_in")?.share).toBe("row");
    expect(byTable(plain, "public.member_in")?.reason).toContain(
      "without listing a permission key",
    );
    expect(byTable(plain, "public.member_any")?.share).toBe("row");
    expect(byTable(plain, "public.cast_key")).toStrictEqual({
      table: "public.cast_key",
      share: "tenant",
      column: "organization_id",
      permissions: ["invoice.read"],
    });
    expect(byTable(plain, "public.or_by_perm")).toStrictEqual({
      table: "public.or_by_perm",
      share: "tenant",
      column: "organization_id",
      permissions: ["invoice.read", "note.read"],
    });
    expect(byTable(plain, "public.and_plan")).toStrictEqual({
      table: "public.and_plan",
      share: "tenant",
      column: "organization_id",
      permissions: ["invoice.read"],
    });
    expect(byTable(plain, "public.or_plan")?.share).toBe("row");
    expect(byTable(plain, "public.and_plain")?.share).toBe("row");
    expect(byTable(plain, "public.neg_two_cols")?.share).toBe("row");
    expect(byTable(plain, "public.neg_extra_pred")?.share).toBe("row");
    expect(byTable(plain, "public.neg_not")?.share).toBe("row");

    // Compound plain-helper checks stay row even with unconditional policy
    // so better-supabase BS428 stays aligned; or_plan and negatives stay row.
    const configured = await configuredTableReads(cwd, {
      policy: "./policy.ts",
      rls: { dialect: "supabase" },
    });
    expect(byTable(configured, "public.or_plan")?.share).toBe("row");
    expect(byTable(configured, "public.and_plain")?.share).toBe("row");
    expect(byTable(configured, "public.neg_two_cols")?.share).toBe("row");
    expect(byTable(configured, "public.neg_extra_pred")?.share).toBe("row");
    expect(byTable(configured, "public.neg_not")?.share).toBe("row");
  });
});
