import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { PermDockConfig } from "../../src/cli/types.ts";
import type { Principal } from "../../src/core/subject.ts";

import { blockMembershipSource } from "../../src/better-supabase/block-memberships.ts";
import { pd157 } from "../../src/cli/doctor/membership-writes.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";

const permissions = definePermissions({
  members: resource({
    actions: ["manage"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});

function policyWith(assigns: boolean) {
  return definePolicy(
    { permissions },
    {
      subject: (user: Principal | null) => user,
      scopes: { organization: { key: "organization_id" } },
      roles: [
        role("owner", [allow(permissions.members.manage)], {
          on: "organization",
          min: 1,
          ...(assigns ? { assigns: ["owner", "admin", "member"] } : {}),
        }),
        role("admin", [allow(permissions.members.manage)], {
          on: "organization",
          ...(assigns ? { assigns: ["member"] } : {}),
        }),
        role("member", [], { on: "organization" }),
      ],
    },
  );
}

const TABLE = `create table public.organization_members (
  id uuid primary key,
  organization_id uuid not null,
  user_id uuid not null,
  role text not null
);
alter table public.organization_members enable row level security;
`;
const WRITE = `create policy members_write on public.organization_members for insert to authenticated
  with check (organization_id = any(array(select permdock.permitted_organization_ids('members.manage'))));
`;

const dirs: string[] = [];

function project(
  files: Readonly<Record<string, string>>,
  config: Omit<PermDockConfig, "policy">,
  assigns = false,
) {
  const cwd = mkdtempSync(join(tmpdir(), "permdock-pd157-"));
  dirs.push(cwd);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(cwd, path)), { recursive: true });
    writeFileSync(join(cwd, path), text);
  }
  const policy = policyWith(assigns);
  return {
    cwd,
    config: { ...config, policy: "./policy.ts" },
    policy: () => Promise.resolve(policy),
  };
}

const MEMBERSHIPS: PermDockConfig["rls"] = {
  memberships: {
    scopes: {
      organization: {
        table: "organization_members",
        user: "user_id",
        role: "role",
        columns: { organization: "organization_id" },
      },
    },
  },
};

describe("PD157 writable membership table without assignment checks", () => {
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  describe("plain Supabase (rls.memberships)", () => {
    const MIGRATION = "supabase/migrations/20260101000000_members.sql";

    it("reports an insert policy for authenticated when no role declares assigns", async () => {
      const findings = await pd157(
        project({ [MIGRATION]: `${TABLE}${WRITE}` }, { rls: MEMBERSHIPS }),
      );
      expect(findings.map((item) => item.message)).toStrictEqual([
        `${MIGRATION}:8 policy members_write lets authenticated insert rows of the membership table public.organization_members, and no role declares assigns, so a member who may write memberships can give themselves any role, the owner's included`,
      ]);
      expect(findings[0]?.fix).toContain("rls.assignments");
    });

    it("reports assigns that rls.assignments does not enforce", async () => {
      const findings = await pd157(
        project(
          { [MIGRATION]: `${TABLE}${WRITE}` },
          { rls: MEMBERSHIPS },
          true,
        ),
      );
      expect(findings[0]?.message).toContain(
        "rls.assignments does not guard it",
      );
    });

    it("accepts assigns with rls.assignments, a read-only table and a revoked privilege", async () => {
      expect(
        await pd157(
          project(
            { [MIGRATION]: `${TABLE}${WRITE}` },
            { rls: { ...MEMBERSHIPS, assignments: true } },
            true,
          ),
        ),
      ).toStrictEqual([]);
      const read = `create policy members_read on public.organization_members for select to authenticated using (true);\n`;
      expect(
        await pd157(
          project({ [MIGRATION]: `${TABLE}${read}` }, { rls: MEMBERSHIPS }),
        ),
      ).toStrictEqual([]);
      const revoked = `revoke all on public.organization_members from anon, authenticated;
grant select on public.organization_members to authenticated;
`;
      expect(
        await pd157(
          project(
            { [MIGRATION]: `${TABLE}${revoked}${WRITE}` },
            { rls: MEMBERSHIPS },
          ),
        ),
      ).toStrictEqual([]);
    });
  });

  describe("better-supabase (blockMembershipSource)", () => {
    const BLOCK = "supabase/schemas/900_better_supabase_004_memberships.sql";
    const APP = "supabase/schemas/public/organization_memberships.sql";
    const APP_TABLE = `create table public.organization_memberships (
  id uuid primary key,
  organization_id uuid not null,
  user_id uuid not null,
  role text not null
);
`;
    // What the memberships block writes: read access and restrictive tenant scopes.
    const BLOCK_SQL = `grant select on "public"."organization_memberships" to authenticated;
create policy bsb_tenant_scope_insert on "public"."organization_memberships" as restrictive
  for insert to authenticated with check (organization_id = better_supabase.current_tenant_id());
`;
    const config = {
      rls: {
        membershipSources: [
          blockMembershipSource({ table: "public.organization_memberships" }),
        ],
      },
    };

    it("accepts the block's own read grant and restrictive policies", async () => {
      expect(
        await pd157(project({ [APP]: APP_TABLE, [BLOCK]: BLOCK_SQL }, config)),
      ).toStrictEqual([]);
    });

    it("reports an app policy that lets members insert into the block's table", async () => {
      const write = `grant insert on public.organization_memberships to authenticated;
create policy memberships_invite on public.organization_memberships for insert to authenticated
  with check (organization_id = better_supabase.current_tenant_id());
`;
      const findings = await pd157(
        project({ [APP]: `${APP_TABLE}${write}`, [BLOCK]: BLOCK_SQL }, config),
      );
      expect(findings.map((item) => item.target)).toStrictEqual([
        "public.organization_memberships",
      ]);
    });
  });
});
