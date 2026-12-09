import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { DoctorFinding } from "../../src/cli/shared/doctor-types.ts";
import type { PermDockConfig, ScanResult } from "../../src/cli/types.ts";

import { buildCatalog } from "../../src/cli/catalog-doc.ts";
import { SUBJECT_REGISTRY_KEYS_FROM_PROVIDER } from "../../src/cli/doctor/better-supabase-version.ts";
import { pd094 } from "../../src/cli/doctor/better-supabase.ts";
import { definePermissions, resource } from "../../src/index.ts";
import { junctionMembershipSource } from "../../src/supabase/index.ts";
import { policy } from "../fixtures/named-scopes.ts";

const through = { through: "roles", on: { role_id: "id" }, column: "key" };

const permdock: PermDockConfig = {
  policy: "p.ts",
  betterSupabase: { config: "better-supabase.config.ts" },
  rls: {
    memberships: {
      scopes: {
        organization: {
          table: "organization_users",
          user: "user_id",
          role: through,
          columns: { organization: "organization_id" },
        },
      },
    },
    suspension: {
      users: { table: "profiles", id: "user_id", disabledAt: "disabled_at" },
      scopes: {
        organization: {
          table: "organizations",
          id: "id",
          disabledAt: "closed_at",
        },
      },
    },
  },
  supabase: {
    hook: {
      memberships: [
        junctionMembershipSource({
          table: "organization_users",
          scope: "organization",
          roles: through,
        }),
      ],
    },
  },
};

const { policy: _path, ...withoutPolicy } = permdock;

const roles = '{ table: "public.roles", id: "id", column: "key" }';
const tenant =
  '{ table: "public.organizations", id: "id", disabledAt: "closed_at" }';
const user =
  '{ table: "public.profiles", id: "user_id", disabledAt: "disabled_at" }';

const dirs: string[] = [];

async function findings(
  body: string,
  config: PermDockConfig = permdock,
  catalog?: string,
): Promise<readonly (string | undefined)[]> {
  const cwd = mkdtempSync(join(tmpdir(), "permdock-pd094-"));
  dirs.push(cwd);
  if (catalog !== undefined) {
    writeFileSync(join(cwd, "permissions.catalog.json"), catalog);
  }
  writeFileSync(
    join(cwd, "better-supabase.config.ts"),
    `export default ${body};\n`,
  );
  const found = await pd094({
    cwd,
    config,
    policy: () => Promise.resolve(policy),
  });
  return found.map((finding) => finding.target);
}

describe("PD094", () => {
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports values better-supabase would fill from the provider", async () => {
    expect(
      await findings(`{
  blocks: {
    memberships: { options: { roleThrough: ${roles} } },
    permissions: { model: "provider", disabled: { tenant: ${tenant}, user: ${user} } },
  },
}`),
    ).toStrictEqual([
      "blocks.memberships.options.roleThrough",
      "blocks.permissions.disabled.tenant",
      "blocks.permissions.disabled.user",
    ]);
  });

  it("compares SQL names by case and whitespace, as BS427 does", async () => {
    expect(
      await findings(`{
  blocks: {
    memberships: { options: { roleThrough: { column: "KEY", id: "id", table: "public.roles" } } },
  },
}`),
    ).toStrictEqual(["blocks.memberships.options.roleThrough"]);
  });

  it("reports a roleThrough with the custom-role table's tenant and scope", async () => {
    const scoped: PermDockConfig = {
      ...permdock,
      rls: {
        ...permdock.rls,
        customRoleWrites: {
          roles: {
            table: "roles",
            key: "key",
            tenant: "organization_id",
            scope: "scope",
          },
        },
      },
    };
    expect(
      await findings(
        `{
  blocks: { memberships: { options: { roleThrough: {
    table: "public.roles", id: "id", column: "key",
    tenant: "organization_id", where: "{row}.scope = 'organization'",
  } } } },
}`,
        scoped,
      ),
    ).toStrictEqual(["blocks.memberships.options.roleThrough"]);
  });

  it("reports a column string where the provider supplies the row form", async () => {
    expect(
      await findings(`{
  blocks: { permissions: { disabled: { user: "public.profiles.disabled_at" } } },
}`),
    ).toStrictEqual(["blocks.permissions.disabled.user"]);
  });

  it("reports a claimsHook equal to the provider's token hook", async () => {
    expect(
      await findings(`{
  blocks: { impersonation: { options: { claimsHook: "permdock.custom_access_token_hook" } } },
}`),
    ).toStrictEqual(["blocks.impersonation.options.claimsHook"]);
  });

  describe("platformRoles", () => {
    const withPlatform: PermDockConfig = {
      ...permdock,
      rls: {
        ...permdock.rls,
        customRoles: true,
        roles: { table: "public.user_roles", role: through },
      },
    };
    const platformRoles = (canAssign: string, where = "") => `{
  blocks: { invitations: { options: { platformRoles: {
    table: "public.user_roles",
    user: "user_id",
    role: "role_id",
    through: { table: "public.roles", id: "id", column: "key"${where} },
    canAssign: "permdock.permdock_can_assign_any({role}, ${canAssign}, null)",
    canAssignFor: "permdock.permdock_can_assign_any_for({user}, {role}, ${canAssign}, null)",
  } } } },
}`;

    it("reports platformRoles equal to the provider's", async () => {
      expect(
        await findings(platformRoles("null::uuid, 'global'"), withPlatform),
      ).toStrictEqual(["blocks.invitations.options.platformRoles"]);
      expect(
        await findings(platformRoles("null, 'global'"), withPlatform),
      ).toStrictEqual(["blocks.invitations.options.platformRoles"]);
    });

    it("reports a through.where the custom-role table's globalScope restates", async () => {
      const scoped: PermDockConfig = {
        ...withPlatform,
        rls: {
          ...withPlatform.rls,
          customRoleWrites: {
            roles: {
              table: "roles",
              key: "key",
              tenant: "organization_id",
              scope: "scope",
              globalScope: "system",
            },
          },
        },
      };
      expect(
        await findings(
          platformRoles("null, 'global'", `, where: "{row}.scope = 'system'"`),
          scoped,
        ),
      ).toStrictEqual(["blocks.invitations.options.platformRoles"]);
    });

    it("keeps a narrower platformRoles override", async () => {
      expect(
        await findings(
          platformRoles("null, 'global'", `, where: "{row}.scope = 'system'"`),
          withPlatform,
        ),
      ).toStrictEqual([]);
    });
  });

  it("builds the provider from the database manifest of a project without a hook", async () => {
    const { supabase: _supabase, ...hookless } = permdock;
    expect(
      await findings(
        `{ blocks: { memberships: { options: { roleThrough: ${roles} } }, permissions: { model: "provider", disabled: { user: ${user} } } } }`,
        { ...hookless, rls: { ...hookless.rls, authorize: "database" } },
      ),
    ).toStrictEqual([
      "blocks.memberships.options.roleThrough",
      "blocks.permissions.disabled.user",
    ]);
  });

  it("stays silent when the project's catalog does not parse", async () => {
    expect(
      await findings(
        `{ blocks: { memberships: { options: { roleThrough: ${roles} } } } }`,
        permdock,
        "{}",
      ),
    ).toStrictEqual([]);
  });

  it("stays silent when the provider would not fill the value", async () => {
    expect(
      await findings(`{
  roleThrough: ${roles},
  blocks: {
    memberships: { options: { roleThrough: { table: "public.other_roles", id: "id", column: "key" } } },
    permissions: { disabled: { tenant: ${tenant}, user: ${user} } },
  },
}`),
    ).toStrictEqual([]);
    expect(
      await findings(`{
  blocks: {
    permissions: { model: "provider", disabled: { tenant: { table: "public.organizations", id: "id", disabledAt: "archived_at" } } },
  },
}`),
    ).toStrictEqual([]);
    expect(
      await findings(
        `{ blocks: { memberships: { options: { roleThrough: ${roles} } }, permissions: { model: "provider", disabled: { user: ${user} } } } }`,
        {
          policy: "p.ts",
          betterSupabase: { config: "better-supabase.config.ts" },
        },
      ),
    ).toStrictEqual([]);
    expect(
      await findings(
        `{ blocks: { permissions: { model: "provider", disabled: { user: ${user} } } } }`,
        withoutPolicy,
      ),
    ).toStrictEqual([]);
    expect(
      await findings('{ blocks: { permissions: { activeTenant: "claim" } } }'),
    ).toStrictEqual([]);
  });

  describe("block keys the provider supplies", () => {
    const scan: ScanResult = {
      roots: [],
      definitionFiles: {},
      usages: {},
      unknown: [],
      dynamic: [],
      roleNames: [],
      planNames: [],
      allowKeys: [],
      snapshots: [],
      unparsed: [],
    };
    const catalog = JSON.stringify(
      buildCatalog(
        definePermissions({
          quote: resource({
            actions: { share: { answers: ["blocks.share-links.create"] } },
          }),
          record: resource({
            actions: { relate: { answers: ["blocks.relations.create"] } },
          }),
        }),
        scan,
        "2026-12-09T00:00:00Z",
      ),
    );
    const body = `{
  blocks: {
    "share-links": { permissions: { create: "quote.share" } },
    relations: { permissions: { create: "record.relate" } },
  },
}`;

    async function keyFindings(
      version: string,
    ): Promise<readonly DoctorFinding[]> {
      const cwd = mkdtempSync(join(tmpdir(), "permdock-pd094-keys-"));
      dirs.push(cwd);
      writeFileSync(join(cwd, "package.json"), "{}\n");
      const dir = join(cwd, "node_modules", "better-supabase");
      mkdirSync(dir, { recursive: true });
      writeFileSync(
        join(dir, "package.json"),
        JSON.stringify({ name: "better-supabase", version }),
      );
      writeFileSync(join(cwd, "permissions.catalog.json"), catalog);
      writeFileSync(
        join(cwd, "better-supabase.config.ts"),
        `export default ${body};\n`,
      );
      return pd094({
        cwd,
        config: permdock,
        policy: () => Promise.resolve(policy),
      });
    }

    const shape = (found: readonly DoctorFinding[]) =>
      found.map((finding) => `${finding.severity} ${finding.target ?? ""}`);

    it("tells an app on 0.103.0 or later to remove a repeated key", async () => {
      expect(shape(await keyFindings("0.103.0"))).toContain(
        "error blocks.share-links.permissions.create",
      );
      expect(shape(await keyFindings("0.104.2"))).toContain(
        "error blocks.share-links.permissions.create",
      );
    });

    it("keeps a repeated key before 0.103.0, where removing it changes the SQL", async () => {
      for (const version of ["0.102.0", "0.103.0-next.1"]) {
        const found = await keyFindings(version);
        expect(shape(found)).toContain(
          "info blocks.share-links.permissions.create",
        );
        expect(
          found.find(
            (finding) =>
              finding.target === "blocks.share-links.permissions.create",
          )?.fix,
        ).toBe(
          "keep blocks.share-links.permissions.create; it can go from better-supabase 0.103.0 on",
        );
      }
    });

    it("keeps a subject registry block's key before 0.104.0 and removes it from 0.104.0 on", async () => {
      expect(SUBJECT_REGISTRY_KEYS_FROM_PROVIDER).toBe("0.104.0");
      const relation = (found: readonly DoctorFinding[]) =>
        found.find(
          (finding) => finding.target === "blocks.relations.permissions.create",
        );
      for (const version of ["0.103.0", "0.104.0-next.0"]) {
        const found = relation(await keyFindings(version));
        expect(`${version} ${found?.severity ?? ""}`).toBe(`${version} info`);
        expect(found?.fix).toBe(
          "keep blocks.relations.permissions.create; it can go from better-supabase 0.104.0 on",
        );
      }
      for (const version of ["0.104.0", "0.105.1"]) {
        const found = relation(await keyFindings(version));
        expect(`${version} ${found?.severity ?? ""}`).toBe(`${version} error`);
        expect(found?.fix).toBe(
          "delete blocks.relations.permissions.create from the better-supabase config",
        );
      }
    });
  });
});
