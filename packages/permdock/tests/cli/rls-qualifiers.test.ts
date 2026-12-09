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

import { rlsGenerate } from "./rls-call.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "./fixtures/mini-app");
const TMP = join(HERE, "../../tmp");

const temps: string[] = [];

type Shape = {
  readonly qualifier?: boolean;
  readonly authorize?: "database" | "jwt";
  readonly values?: boolean;
  readonly extra?: string;
};

function appWith(shape: Shape = {}): string {
  const {
    qualifier = true,
    authorize = "database",
    values = true,
    extra = "",
  } = shape;
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(join(TMP, "rls-qualifiers-"));
  temps.push(dir);
  cpSync(FIXTURE, dir, { recursive: true });
  writeFileSync(
    join(dir, "src/records.ts"),
    `import { allow, definePermissions, definePolicy, resource, role } from 'permdock';

export const permissions = definePermissions({
  customRecord: resource({
    id: 'id',
    actions: ['read', 'update'],
    relations: { org: { field: 'orgId', memberOf: 'tenant' } },
    ${qualifier ? "qualifier: { field: 'objectType' }," : ""}
  }),
});

export const policy = definePolicy(permissions, {
  roles: [
    role('admin', [allow([permissions.customRecord.read, permissions.customRecord.update])], { on: 'tenant' }),
  ],
  scopes: { tenant: { key: 'orgId' } },
  subject: () => null,
});
`,
  );
  writeFileSync(
    join(dir, "permdock.config.ts"),
    `export default {
  permissions: './src/records.ts',
  policy: './src/records.ts',
  rls: {
    dialect: 'supabase',
    scopeTypes: { tenant: 'text' },
    authorize: '${authorize}',
    customRoles: true,${values ? "\n    qualifiers: { customRecord: { table: 'public.object_types', column: 'key', tenant: 'org_id' } }," : ""}${extra}
    ${
      authorize === "database"
        ? "memberships: { scopes: { tenant: { table: 'organization_members', columns: { tenant: 'organization_id' }, user: 'user_id', role: 'role' } } },"
        : ""
    }
  },
};
`,
  );
  return dir;
}

async function generate(
  cwd: string,
): Promise<{
  readonly code: number;
  readonly sql: string;
  readonly out: string;
}> {
  const result = await rlsGenerate(["--target", "sql", "--out", "rls.sql"], {
    cwd,
  });
  return {
    code: result.code,
    out: result.stdout + result.stderr,
    sql: result.code === 0 ? readFileSync(join(cwd, "rls.sql"), "utf8") : "",
  };
}

describe("rls generate with a qualified resource", () => {
  afterEach(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("adds the qualifier column, the qualified arm and the helper, and ORs a pair test into the ceiling grant's policy", async () => {
    const { code, sql } = await generate(appWith());
    expect(code).toBe(0);
    expect(sql).toContain(
      "add column if not exists qualifier text check (qualifier ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')",
    );
    expect(sql).toContain("check (effect = 'allow' or qualifier is null)");
    expect(sql).toContain('"custom_role_permissions_nnd_q_key"');
    expect(sql).toContain("permission || coalesce('@' || c.qualifier, '')");
    expect(sql).toContain(
      "select pdk_c.grant_key || case when pdk_c.effect = 'allow' then '@' || pdk_q.qualifier else '' end",
    );
    expect(sql).toContain(
      'create or replace function "permdock".permitted_custom_record_qualifiers(p_grant text)',
    );
    expect(sql).toContain('from "public"."object_types" v');
    expect(sql).toContain(
      `("orgId", "objectType") in (select q.tenant_id, q.qualifier from "permdock".permitted_custom_record_qualifiers('customRecord.read') q)`,
    );
    expect(sql).toContain("hint = 'unknown-qualifier'");
    expect(sql).not.toMatch(/service_role/iu);
  });

  it("emits nothing qualifier-shaped without a qualifier", async () => {
    const { code, sql } = await generate(
      appWith({ qualifier: false, values: false }),
    );
    expect(code).toBe(0);
    expect(sql).not.toContain("qualifier");
  });

  it("refuses what it does not compile yet: jwt mode, a missing values table, legacy copies and by-id writers", async () => {
    const jwt = await generate(appWith({ authorize: "jwt" }));
    expect(jwt.code).not.toBe(0);
    expect(jwt.out).toContain("rls.authorize 'database' only");
    const missing = await generate(appWith({ values: false }));
    expect(missing.code).not.toBe(0);
    expect(missing.out).toContain("set rls.qualifiers.customRecord");
    const byId = await generate(
      appWith({
        extra:
          "\n    customRoleWrites: { roles: { table: 'public.roles', key: 'key', tenant: 'org_id', primaryKey: 'id' } },",
      }),
    );
    expect(byId.code).not.toBe(0);
    expect(byId.out).toContain("by-id writers");
  });
});
