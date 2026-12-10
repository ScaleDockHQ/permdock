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

describe("rls relationship levels", () => {
  afterEach(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  async function generate(): Promise<string> {
    mkdirSync(TMP, { recursive: true });
    const dir = mkdtempSync(join(TMP, "rls-relationship-levels-"));
    temps.push(dir);
    cpSync(FIXTURE, dir, { recursive: true });
    writeFileSync(
      join(dir, "src/levels.ts"),
      `import { allow, definePermissions, definePolicy, relationshipLevels, resource, role } from 'permdock';

const rules = relationshipLevels({
  owner: 'ownerId',
  relationships: {
    manager: { claim: 'manager_ids' },
    subordinate: { resource: 'employee', relation: 'manager', link: 'ownerEmployee', field: 'ownerEmployeeId', depth: 8 },
    team: { scope: 'team', field: 'teamId' },
    company: true,
  },
});

export const permissions = definePermissions({
  employee: resource({
    id: 'id',
    actions: ['read'],
    parent: { field: 'managerId', resource: 'employee' },
    relations: {
      org: { field: 'orgId', memberOf: 'tenant' },
      manager: { principal: 'managerId' },
    },
  }),
  doc: resource({
    id: 'id',
    actions: ['read', 'update'],
    links: { ownerEmployee: { field: 'ownerEmployeeId', resource: 'employee' } },
    relations: { org: { field: 'orgId', memberOf: 'tenant' } },
    levels: rules.levels,
  }),
});

export const policy = definePolicy(permissions, {
  roles: [
    role('admin', [allow([permissions.doc.read, permissions.doc.update])], { on: 'tenant' }),
    role('member', [], { on: 'team' }),
  ],
  scopes: { tenant: { key: 'orgId' }, team: { key: 'teamId', within: 'tenant' } },
  subject: () => null,
});
`,
    );
    writeFileSync(
      join(dir, "permdock.config.ts"),
      `export default {
  permissions: './src/levels.ts',
  policy: './src/levels.ts',
  rls: {
    dialect: 'supabase',
    scopeTypes: { tenant: 'text', team: 'text' },
    authorize: 'database',
    customRoles: true,
    memberships: { scopes: {
      tenant: { table: 'organization_members', columns: { tenant: 'organization_id' }, user: 'user_id', role: 'role' },
      team: { table: 'team_members', columns: { team: 'team_id', tenant: 'organization_id' }, user: 'user_id', role: 'role' },
    } },
  },
};
`,
    );
    const result = await rlsGenerate(["--target", "sql", "--out", "rls.sql"], {
      cwd: dir,
    });
    if (result.code !== 0) {
      throw new Error(result.stdout + result.stderr);
    }
    return readFileSync(join(dir, "rls.sql"), "utf8");
  }

  it("compiles every relationship level to a leveled grant key", async () => {
    const sql = await generate();
    for (const level of [
      "own",
      "manager",
      "subordinate",
      "team",
      "company",
      "unowned",
    ]) {
      expect(sql).toContain(`'doc.read@${level}'`);
    }
    expect(sql).toMatch(/principal\.claims|manager_ids/u);
    expect(sql).toContain("permdock_closure");
    expect(sql).toContain('"ownerEmployeeId"');
    expect(sql).not.toMatch(/service_role/iu);
  }, 90_000);
});
