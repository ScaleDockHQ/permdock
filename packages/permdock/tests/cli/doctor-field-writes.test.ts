import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { PermDockConfig } from "../../src/cli/types.ts";
import type { Principal } from "../../src/core/subject.ts";

import { pd161 } from "../../src/cli/doctor/field-writes.ts";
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
