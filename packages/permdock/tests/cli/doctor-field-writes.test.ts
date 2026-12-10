import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { PermDockConfig } from "../../src/cli/types.ts";
import type { Principal } from "../../src/core/subject.ts";

import { pd161, pd166 } from "../../src/cli/doctor/field-writes.ts";
import { allow, deny } from "../../src/core/grant-builders.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";

const permissions = definePermissions({
  invoice: resource({
    actions: ["read", "update"],
    relations: { org: { field: "org_id", memberOf: "org" } },
  }),
});

const policy = definePolicy(
  { permissions },
  {
    subject: (user: Principal | null) => user,
    scopes: { org: { key: "org_id" } },
    roles: [
      role(
        "editor",
        [
          allow(permissions.invoice.update),
          deny(permissions.invoice.update, { fields: ["amount"] }),
        ],
        { on: "org" },
      ),
    ],
  },
);

const dirs: string[] = [];

describe("PD161", () => {
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  function project(migration: string | undefined, rls: PermDockConfig["rls"]) {
    const cwd = mkdtempSync(join(tmpdir(), "permdock-pd161-"));
    dirs.push(cwd);
    if (migration !== undefined) {
      mkdirSync(join(cwd, "supabase/migrations"), { recursive: true });
      writeFileSync(join(cwd, "supabase/migrations/0001_rls.sql"), migration);
    }
    const config: PermDockConfig = {
      policy: "./policy.ts",
      ...(rls === undefined ? {} : { rls }),
    };
    return { cwd, config, policy: () => Promise.resolve(policy) };
  }

  const trigger = (table: string): string =>
    `create trigger "_permdock_field_writes"\n  before update on ${table}\n  for each row execute function permdock.f();\n`;

  it("names a table whose write grants limit a column and has no trigger", async () => {
    const findings = await pd161(project(undefined, { fieldWrites: true }));
    expect(findings).toMatchObject([
      {
        code: "PD161",
        severity: "warning",
        message: expect.stringContaining(
          "rls.fieldWrites guards amount on invoice, but no migration creates its _permdock_field_writes trigger",
        ),
      },
    ]);
  });

  it("stays quiet once a migration creates the trigger, or without the option", async () => {
    expect(
      await pd161(
        project(trigger(`"public"."invoice"`), { fieldWrites: true }),
      ),
    ).toStrictEqual([]);
    expect(await pd161(project(undefined, {}))).toStrictEqual([]);
  });
});

const vouchers = definePermissions({
  voucher: resource({
    actions: ["create"],
    relations: { org: { field: "org_id", memberOf: "org" } },
  }),
});

const voucherPolicy = definePolicy(
  { permissions: vouchers },
  {
    subject: (user: Principal | null) => user,
    scopes: { org: { key: "org_id" } },
    roles: [
      role(
        "clerk",
        [
          allow(vouchers.voucher.create),
          // Every column a default fills stays the database's.
          deny(vouchers.voucher.create, {
            fields: [
              "id",
              "id2",
              "stamp",
              "owner",
              "kept",
              "seq",
              "ident",
              "number",
              "code",
              "note",
            ],
          }),
        ],
        { on: "org" },
      ),
    ],
  },
);

describe("PD166", () => {
  const made: string[] = [];
  afterEach(() => {
    for (const dir of made.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  function project(migration: string, rls: PermDockConfig["rls"]) {
    const cwd = mkdtempSync(join(tmpdir(), "permdock-pd166-"));
    made.push(cwd);
    mkdirSync(join(cwd, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(cwd, "supabase/migrations/0001_vouchers.sql"),
      migration,
    );
    return {
      cwd,
      config: {
        policy: "./policy.ts",
        ...(rls === undefined ? {} : { rls }),
      } satisfies PermDockConfig,
      policy: () => Promise.resolve(voucherPolicy),
    };
  }

  const schema = `
create sequence public.voucher_numbers;
create function public.allocate_code() returns text language sql as $$ select 'x' $$;
create function public.tenant_code() returns text language sql stable as $$ select 'x' $$;
create table public.voucher (
  id uuid default gen_random_uuid(),
  id2 uuid default extensions.uuid_generate_v4(),
  org_id text,
  body text,
  stamp timestamptz default now(),
  owner uuid default auth.uid(),
  kept text default public.tenant_code(),
  seq serial,
  ident bigint generated always as identity,
  number bigint default nextval('public.voucher_numbers'),
  code text default public.allocate_code(),
  note text default 'x'
);
`;

  it("names a guarded insert column whose default the trigger will not run again", async () => {
    const findings = await pd166(project(schema, { fieldWrites: true }));
    expect(
      findings.map((finding) => [finding.code, finding.target]),
    ).toStrictEqual([
      ["PD166", "public.voucher.number"],
      ["PD166", "public.voucher.code"],
    ]);
    expect(findings[0]?.message).toContain("calls nextval");
    expect(findings[1]?.message).toContain("calls public.allocate_code");
  });

  it("follows a later set or drop default, and stays quiet without the option", async () => {
    const later = `${schema}
alter table public.voucher alter column number set default 0;
alter table public.voucher alter column code drop default;
`;
    expect(await pd166(project(later, { fieldWrites: true }))).toStrictEqual(
      [],
    );
    expect(await pd166(project(schema, {}))).toStrictEqual([]);
  });
});
