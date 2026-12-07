import { describe, expect, it } from "vitest";

import {
  ceilingGrants,
  resolveCustomRole,
} from "../../src/core/custom-roles.ts";
import { allow, deny } from "../../src/core/grant-builders.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { defineRoles } from "../../src/core/vocabulary.ts";
import { policy as scaleCustomPolicy } from "../bench/scale-matrix.ts";
import { policy as namedScopes } from "../fixtures/named-scopes.ts";

const permissions = definePermissions({
  post: resource({
    id: "id",
    actions: ["read", "update", "delete"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});
const roles = defineRoles({
  admin: { on: "tenant" },
  editor: { on: "tenant" },
  viewer: { on: "tenant" },
});
const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { tenant: { key: "orgId" } },
    subject: (user: { readonly id: string } | null) =>
      user === null ? null : { id: user.id },
    roles: [
      role(roles.admin, [
        allow(permissions.post.read),
        allow(permissions.post.update),
        deny(permissions.post.update, { where: { id: "locked" } }),
      ]),
      role(roles.editor, [
        allow(permissions.post.update, { where: { id: "draft" } }),
        allow(permissions.post.read, { where: { id: "draft" } }),
      ]),
      role(roles.viewer, [
        allow(permissions.post.read, { where: { id: "public" } }),
      ]),
    ],
  },
);

describe("the custom-role ceiling by permission key", () => {
  it.each([
    ["three roles", policy],
    ["named scopes", namedScopes],
    ["the scale matrix", scaleCustomPolicy],
  ])("lists every key's grants in ceiling order: %s", (_name, subject) => {
    const index = subject.index.resolve;
    expect([...index.ceilingByKey.keys()]).toStrictEqual([
      ...index.ceilings.keys(),
    ]);
    for (const [scope, ceiling] of index.ceilings) {
      const byKey = index.ceilingByKey.get(scope);
      expect([...(byKey?.keys() ?? [])]).toStrictEqual([
        ...new Set(ceiling.map((grant) => grant.permission.key)),
      ]);
      for (const [key, grants] of byKey ?? []) {
        expect(grants).toStrictEqual(
          ceiling.filter((grant) => grant.permission.key === key),
        );
      }
      expect(ceilingGrants(subject, scope)).toBe(ceiling);
    }
  });

  it("resolves an allow to every ceiling grant of its key, once, in the order the role lists its keys", () => {
    const resolved = resolveCustomRole(policy, {
      name: "writer",
      tenant: "t1",
      grants: [
        { permission: "post.update" },
        { permission: "post.read" },
        { permission: "post.update" },
        { permission: "post.delete" },
      ],
    });
    expect(
      resolved.grants.map((grant) => [
        grant.permission.key,
        grant.effect,
        grant.where ?? null,
      ]),
    ).toStrictEqual([
      ["post.update", "allow", null],
      ["post.update", "allow", { op: "eq", field: "id", value: "draft" }],
      ["post.update", "deny", { op: "eq", field: "id", value: "locked" }],
      ["post.read", "allow", null],
      ["post.read", "allow", { op: "eq", field: "id", value: "draft" }],
      ["post.read", "allow", { op: "eq", field: "id", value: "public" }],
    ]);
    expect(resolved.dropped).toStrictEqual([
      { permission: "post.delete", reason: "outside-ceiling" },
    ]);
  });
});
