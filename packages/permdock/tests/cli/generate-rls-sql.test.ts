import { describe, expect, it } from "vitest";
import { z } from "zod";

import { generateRlsSql } from "../../src/cli/index.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  resource,
} from "../../src/index.ts";

const Doc = z.object({ id: z.string(), orgId: z.string() });
const permissions = definePermissions({
  doc: resource(Doc, {
    actions: ["read", "update"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});
const roles = defineRoles({
  editor: { on: "tenant", assignable: true },
  viewer: { on: "tenant", assignable: true },
});
const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { tenant: { key: "orgId" } },
    grants: [
      allow(permissions.doc.read, { to: roles.viewer }),
      allow(permissions.doc.update, { to: roles.editor }),
    ],
    subject: () => null,
  },
);

describe(generateRlsSql, () => {
  it("generates the policies, helpers and grant keys in memory", () => {
    const result = generateRlsSql(policy, {
      rls: { tables: { doc: "public.docs" } },
    });
    expect(result.ok).toBe(true);
    if (!result.ok) {
      return;
    }
    expect(result.policies).toContain('"public"."docs"');
    expect(result.policies).toContain("create policy");
    expect(result.helpers.length).toBeGreaterThan(0);
    expect(result.text).toContain(result.policies.trim().split("\n")[0]);
    expect(
      result.grantKeys.map((row) => [row.role, row.permission, row.effect]),
    ).toStrictEqual(
      expect.arrayContaining([
        ["viewer", "doc.read", "allow"],
        ["editor", "doc.update", "allow"],
      ]),
    );
  });

  it("writes no policies with helpersOnly", () => {
    const result = generateRlsSql(policy, {
      rls: { tables: { doc: "public.docs" } },
      helpersOnly: true,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.policies).toBe("");
      expect(result.helpers.length).toBeGreaterThan(0);
    }
  });

  it("answers a refusal as the CLI would", () => {
    const result = generateRlsSql(policy, {
      // SAFETY: a config file is not type-checked, so the generator must refuse bad values.
      rls: { fields: "x" as never },
    });
    expect(result).toStrictEqual({
      ok: false,
      refusal: "rls.fields must be views or mask (got x)",
    });
  });
});
