import { describe, expect, it } from "vitest";

import type { Membership } from "../../src/index.ts";

import { reachableHelperSql } from "../../src/cli/rls/reachable.ts";
import { reachRequirements } from "../../src/core/reach.ts";
import { scopeList } from "../../src/core/scopes.ts";
import {
  allow,
  authenticated,
  definePermissions,
  definePolicy,
  getPermDockSync,
  inherit,
  relation,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  file: resource({
    actions: ["read", "update", "delete"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  drive: resource({
    actions: ["read", "update"],
    relations: {
      org: { field: "orgId", memberOf: "tenant" },
      editor: { edge: "drive_shares", object: "drive_id" },
    },
  }),
  node: resource({
    actions: ["update"],
    links: { drive: { field: "driveId", resource: "drive" } },
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  report: resource({
    actions: ["read"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});

const { drive, file, node, report } = permissions;

type User = {
  readonly id: string;
  readonly tenant?: string;
  readonly memberships?: readonly Membership[];
};

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  roles: [
    role("viewer", [allow(file.read)], { on: "tenant", assignable: true }),
    role("owner", [allow([file.read, file.update, file.delete])], {
      on: "tenant",
      assignable: true,
    }),
    role("analyst", [allow(report.read, { where: { orgId: "acme" } })], {
      on: "tenant",
      assignable: true,
    }),
  ],
  grants: [
    allow(drive.update, {
      requires: [file.read, file.update],
      to: authenticated(),
    }),
    allow(drive.update, { requires: file.read, to: relation(drive, "editor") }),
    allow(node.update, {
      requires: file.read,
      to: inherit(drive.update, { through: ["drive"] }),
    }),
  ],
  subject: (user: User) => ({
    id: user.id,
    roles: [],
    ...(user.tenant === undefined ? {} : { tenant: user.tenant }),
    memberships: user.memberships ?? [],
  }),
});

const member = (roles: readonly string[]): Membership => ({
  scope: "tenant",
  id: "acme",
  roles,
});

const reachable = (roles: readonly string[]): string[] =>
  getPermDockSync(policy, {
    id: "u",
    tenant: "acme",
    memberships: [member(roles)],
  })
    .grantedPermissions({ scope: "tenant", tenant: "acme", reachable: true })
    .map((permission) => permission.key)
    .toSorted();

describe(reachRequirements, () => {
  it("lists the requires of each grant on a row, without the larger sets", () => {
    expect(reachRequirements(policy, drive.update.key)).toStrictEqual([
      ["file.read"],
    ]);
  });

  it("follows an inherited permission through its own grants", () => {
    expect(reachRequirements(policy, node.update.key)).toStrictEqual([
      ["file.read"],
    ]);
  });

  it("leaves out role grants", () => {
    expect(reachRequirements(policy, file.update.key)).toStrictEqual([]);
  });
});

describe("grantedPermissions({ reachable: true })", () => {
  it("adds what a share gives once the member holds its requires", () => {
    expect(reachable(["viewer"])).toStrictEqual([
      "drive.update",
      "file.read",
      "node.update",
    ]);
  });

  it("adds a key a role allows under a row condition", () => {
    expect(reachable(["analyst"])).toStrictEqual(["report.read"]);
  });

  it("lists only what a role grants without the option", () => {
    const permdock = getPermDockSync(policy, {
      id: "u",
      tenant: "acme",
      memberships: [member(["viewer"])],
    });

    expect(
      permdock
        .grantedPermissions({ scope: "tenant", tenant: "acme" })
        .map((permission) => permission.key),
    ).toStrictEqual(["file.read"]);
  });

  it("adds nothing in a tenant the subject is not a member of", () => {
    const permdock = getPermDockSync(policy, {
      id: "u",
      tenant: "acme",
      memberships: [member(["viewer"])],
    });

    expect(
      permdock.grantedPermissions({
        scope: "tenant",
        tenant: "globex",
        reachable: true,
      }),
    ).toStrictEqual([]);
  });
});

describe("reachable_<root>_ids_by_permission", () => {
  const sql = reachableHelperSql(
    {
      dialect: "supabase",
      tenantClaim: "tenant_id",
      scopes: scopeList(policy.scopes),
      gucPrefix: "app",
      tenantType: "text",
      schema: "permdock",
    },
    policy,
    false,
  );

  it("starts from the role holders with conditioned allows", () => {
    expect(sql).toContain(
      'select r.id from "permdock".permitted_tenant_ids_by_permission(p_permission, true) r(id)',
    );
  });

  it("adds the members who hold a grant's requires", () => {
    expect(sql).toContain(
      `(p_permission = 'drive.update' and (((select "permdock".permdock_has_permission('file.read')) or m.id in (select "permdock".permitted_tenant_ids_by_permission('file.read')))))`,
    );
    expect(sql).toContain(`(p_permission = 'node.update' and (`);
    expect(sql).toContain(
      `revoke execute on function "permdock".reachable_tenant_ids_by_permission(text) from public, anon;`,
    );
  });

  it("is Supabase only", () => {
    expect(
      reachableHelperSql(
        {
          dialect: "guc",
          tenantClaim: "tenant_id",
          scopes: scopeList(policy.scopes),
          gucPrefix: "app",
        },
        policy,
        false,
      ),
    ).toBeUndefined();
  });
});
