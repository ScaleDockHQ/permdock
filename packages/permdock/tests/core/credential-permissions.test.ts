import { describe, expect, it } from "vitest";

import type { Permission } from "../../src/core/permission-types.ts";
import type { Subject } from "../../src/core/subject.ts";

import { credentialPermissions } from "../../src/core/credential-permissions.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import {
  decideCredential,
  defineRoles,
  fromSnapshot,
  memoryCustomRoleSource,
} from "../../src/index.ts";

const org = { organization: { field: "orgId", memberOf: "organization" } };

const permissions = definePermissions({
  invoice: resource({
    actions: ["read", "update", "delete"],
    collection: ["list", "create"],
    relations: org,
  }),
  report: resource({
    actions: {
      read: {},
      export: { readOnly: true },
      transfer: { interactiveOnly: true },
    },
    relations: org,
  }),
  platform: resource({ collection: ["audit", "suspend"] }),
});

const { invoice, report, platform } = permissions;

const policy = definePolicy(
  { permissions },
  {
    subject: (user: Subject) => user.principal,
    scopes: { organization: { key: "orgId" } },
    roles: [
      role(
        "owner",
        [
          allow([invoice.read, invoice.update, invoice.delete]),
          allow([invoice.list, invoice.create]),
          allow([report.read, report.export, report.transfer]),
        ],
        { on: "organization" },
      ),
      role(
        "accountant",
        [
          allow([invoice.read, invoice.list, invoice.create]),
          allow(invoice.update, { where: { status: "draft" } }),
          allow(report.read),
        ],
        { on: "organization" },
      ),
      role("reader", [allow([invoice.read, invoice.list, report.read])], {
        on: "organization",
      }),
      role("staff", [allow([platform.audit, platform.suspend])]),
    ],
  },
);

function subjectOf(
  roles: readonly string[],
  extra: Partial<Subject> & { readonly global?: readonly string[] } = {},
): Subject {
  const { global, ...rest } = extra;
  return {
    principal: {
      id: "u_1",
      kind: "user",
      tenant: "o_1",
      ...(global === undefined ? {} : { roles: global }),
      memberships:
        roles.length === 0 ? [] : [{ scope: "tenant", id: "o_1", roles }],
    },
    context: {},
    ...rest,
  };
}

const keys = (list: readonly Permission[]): readonly string[] =>
  list.map((permission) => permission.key);

function pick(
  roles: readonly string[],
  what: Parameters<typeof credentialPermissions>[1],
  options?: Parameters<typeof credentialPermissions>[2],
  extra?: Parameters<typeof subjectOf>[1],
) {
  const picked = credentialPermissions(
    getPermDockSync(policy, subjectOf(roles, extra)),
    what,
    options,
  );
  return {
    permissions: keys(picked.permissions),
    refused: keys(picked.refused.map((entry) => entry.permission)),
  };
}

describe(credentialPermissions, () => {
  it("picks the read-only permissions the creator holds with the read preset", () => {
    expect(pick(["owner"], { preset: "read" })).toStrictEqual({
      permissions: [
        "invoice.read",
        "invoice.list",
        "report.read",
        "report.export",
      ],
      refused: [],
    });
    expect(pick(["reader"], { preset: "read" })).toStrictEqual({
      permissions: ["invoice.read", "invoice.list", "report.read"],
      refused: ["report.export"],
    });
  });

  it("picks every permission with the write preset and refuses what is interactive or global", () => {
    expect(pick(["owner"], { preset: "write" })).toStrictEqual({
      permissions: [
        "invoice.read",
        "invoice.update",
        "invoice.delete",
        "invoice.list",
        "invoice.create",
        "report.read",
        "report.export",
      ],
      refused: ["report.transfer", "platform.audit", "platform.suspend"],
    });
  });

  it("counts a permission the creator holds under a row condition as held", () => {
    expect(pick(["accountant"], { pattern: "invoice.*" })).toStrictEqual({
      permissions: [
        "invoice.read",
        "invoice.update",
        "invoice.list",
        "invoice.create",
      ],
      refused: ["invoice.delete"],
    });
  });

  it("picks what a role allows and refuses what the creator does not hold", () => {
    expect(pick(["owner"], { role: "accountant" })).toStrictEqual({
      permissions: [
        "invoice.read",
        "invoice.update",
        "invoice.list",
        "invoice.create",
        "report.read",
      ],
      refused: [],
    });
    expect(pick(["reader"], { role: "accountant" })).toStrictEqual({
      permissions: ["invoice.read", "invoice.list", "report.read"],
      refused: ["invoice.update", "invoice.create"],
    });
    const roles = defineRoles({ reader: {} });
    expect(pick(["owner"], { role: roles.reader }).permissions).toStrictEqual([
      "invoice.read",
      "invoice.list",
      "report.read",
    ]);
    expect(pick(["owner"], { role: "nobody" })).toStrictEqual({
      permissions: [],
      refused: [],
    });
  });

  it("picks what a custom role of the tenant allows", () => {
    const customRoles = memoryCustomRoleSource([
      {
        tenant: "o_1",
        name: "clerk",
        grants: [
          { permission: "invoice.read" },
          { permission: "invoice.create" },
        ],
      },
      {
        tenant: "o_2",
        name: "auditor",
        grants: [{ permission: "report.read" }],
      },
    ]);
    const permdock = getPermDockSync(policy, subjectOf(["owner"]), {
      customRoles,
    });
    expect(
      keys(credentialPermissions(permdock, { role: "clerk" }).permissions),
    ).toStrictEqual(["invoice.read", "invoice.create"]);
    expect(credentialPermissions(permdock, { role: "auditor" })).toStrictEqual({
      permissions: [],
      refused: [],
    });
  });

  it("matches a pattern segment by segment", () => {
    expect(pick(["owner"], { pattern: "*.read" }).permissions).toStrictEqual([
      "invoice.read",
      "report.read",
    ]);
    expect(pick(["owner"], { pattern: "invoice.read" })).toStrictEqual({
      permissions: ["invoice.read"],
      refused: [],
    });
    expect(pick(["owner"], { pattern: "*" }).permissions).toHaveLength(7);
    for (const pattern of [
      "",
      "invoice",
      "invoice.",
      ".read",
      "invoice.re*",
      "inv*.read",
      "invoice.*.x",
      "invoice.read.x",
      "__proto__",
      "x".repeat(300),
    ]) {
      expect(pick(["owner"], { pattern })).toStrictEqual({
        permissions: [],
        refused: [],
      });
    }
  });

  it("refuses a listed permission the creator does not hold, an interactive one and a global one", () => {
    expect(
      pick(
        ["reader"],
        {
          permissions: [
            invoice.read,
            invoice.delete,
            report.transfer,
            platform.audit,
          ],
        },
        undefined,
        { global: ["staff"] },
      ),
    ).toStrictEqual({
      permissions: ["invoice.read"],
      refused: ["invoice.delete", "report.transfer", "platform.audit"],
    });
    expect(pick(["owner"], { permissions: [report.transfer] })).toStrictEqual({
      permissions: [],
      refused: ["report.transfer"],
    });
  });

  it("names why each permission is refused", () => {
    const picked = credentialPermissions(
      getPermDockSync(policy, subjectOf(["reader"], { global: ["staff"] })),
      { permissions: [invoice.delete, report.transfer, platform.audit] },
    );
    expect(picked.refused).toStrictEqual([
      { permission: invoice.delete, cause: "not-held" },
      { permission: report.transfer, cause: "interactive-only" },
      { permission: platform.audit, cause: "global" },
    ]);
    expect(picked.refused.every((entry) => Object.isFrozen(entry))).toBe(true);
  });

  it("resolves a listed permission by key and drops one the definitions do not declare", () => {
    // SAFETY: a leaf that crossed a serialisation boundary keeps only its JSON fields.
    const copy = JSON.parse(JSON.stringify(invoice.read)) as Permission;
    const foreign = { ...copy, key: "ledger.read", scope: "ledger:read" };
    const picked = credentialPermissions(
      getPermDockSync(policy, subjectOf(["owner"])),
      { permissions: [copy, foreign] },
    );
    expect(picked.permissions).toStrictEqual([invoice.read]);
    expect(picked.refused).toStrictEqual([]);
  });

  it("joins several picks in definition order without duplicates", () => {
    expect(
      pick(
        ["owner"],
        [
          { pattern: "report.*" },
          { preset: "read" },
          { permissions: [invoice.read, invoice.delete] },
        ],
      ),
    ).toStrictEqual({
      permissions: [
        "invoice.read",
        "invoice.delete",
        "invoice.list",
        "report.read",
        "report.export",
      ],
      refused: ["report.transfer"],
    });
  });

  it("holds a service key to what the creator may hand out", () => {
    expect(
      pick(["owner"], { preset: "write" }, { kind: "service" }).permissions,
    ).toStrictEqual([
      "invoice.read",
      "invoice.update",
      "invoice.delete",
      "invoice.list",
      "invoice.create",
      "report.read",
      "report.export",
    ]);
    expect(
      pick(["reader"], { preset: "write" }, { kind: "service" }),
    ).toStrictEqual({
      permissions: ["invoice.read", "invoice.list", "report.read"],
      refused: [
        "invoice.update",
        "invoice.delete",
        "invoice.create",
        "report.export",
        "report.transfer",
        "platform.audit",
        "platform.suspend",
      ],
    });
  });

  it("refuses everything in a tenant the creator is not a member of", () => {
    expect(
      pick(["owner"], { pattern: "invoice.read" }, { tenant: "o_2" }),
    ).toStrictEqual({ permissions: [], refused: ["invoice.read"] });
  });

  it("holds a delegated creator to what its delegation covers", () => {
    expect(
      pick(["owner"], { pattern: "invoice.*" }, undefined, {
        delegation: { scopes: ["invoice:read", "invoice:list"] },
      }),
    ).toStrictEqual({
      permissions: ["invoice.read", "invoice.list"],
      refused: ["invoice.update", "invoice.delete", "invoice.create"],
    });
  });

  it.each([
    ["anonymous", { principal: null, context: {} }],
    [
      "a link",
      {
        principal: {
          id: "l_1",
          kind: "link",
          tenant: "o_1",
          memberships: [{ scope: "tenant", id: "o_1", roles: ["owner"] }],
        },
        context: {},
      },
    ],
    [
      "a contact",
      {
        principal: {
          id: "c_1",
          kind: "contact",
          tenant: "o_1",
          memberships: [{ scope: "tenant", id: "o_1", roles: ["owner"] }],
        },
        context: {},
      },
    ],
  ] satisfies [string, Subject][])(
    "refuses everything for %s, who cannot create a key",
    (_name, subject) => {
      const picked = credentialPermissions(getPermDockSync(policy, subject), {
        pattern: "invoice.read",
      });
      expect(keys(picked.permissions)).toStrictEqual([]);
      expect(picked.refused).toStrictEqual([
        { permission: invoice.read, cause: "not-held" },
      ]);
    },
  );

  it("picks nothing for a pick it does not know", () => {
    const permdock = getPermDockSync(policy, subjectOf(["owner"]));
    for (const bad of [
      null,
      undefined,
      "read",
      {},
      { preset: "admin" },
      { role: 7 },
      { pattern: 7 },
      { permissions: "invoice.read" },
      { permissions: [null, "invoice.read", {}] },
    ]) {
      expect(
        credentialPermissions(
          permdock,
          // SAFETY: what a JavaScript caller, or a form, can pass in place of a pick.
          bad as unknown as Parameters<typeof credentialPermissions>[1],
        ),
      ).toStrictEqual({ permissions: [], refused: [] });
    }
  });

  it("answers a frozen result and nothing on an instance built from a snapshot", () => {
    const permdock = getPermDockSync(policy, subjectOf(["owner"]));
    const picked = credentialPermissions(permdock, { preset: "read" });
    expect(Object.isFrozen(picked)).toBe(true);
    expect(Object.isFrozen(picked.permissions)).toBe(true);
    expect(
      credentialPermissions(fromSnapshot(permdock.snapshot()), {
        preset: "read",
      }),
    ).toStrictEqual({ permissions: [], refused: [] });
  });

  it("picks only what decideCredential then grants", async () => {
    for (const roles of [["owner"], ["accountant"], ["reader"]]) {
      const permdock = getPermDockSync(policy, subjectOf(roles));
      for (const kind of ["user", "service"] as const) {
        const picked = credentialPermissions(
          permdock,
          { preset: "write" },
          { kind },
        );
        if (picked.permissions.length === 0) {
          continue;
        }
        const base = {
          id: "key_1",
          permissions: picked.permissions,
          expiresAt: "2999-01-01T00:00:00Z",
        };
        const decision = await decideCredential(
          permdock,
          kind === "user"
            ? { ...base, kind }
            : { ...base, kind, tenant: "o_1", roles },
        );
        expect([roles, kind, decision]).toMatchObject([
          roles,
          kind,
          { outcome: "granted" },
        ]);
      }
    }
  });
});
