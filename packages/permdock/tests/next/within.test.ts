import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";
import { createPermDock } from "../../src/next/index.ts";

const permissions = definePermissions({
  invoice: resource({
    id: "id",
    actions: ["read"],
    relations: {
      organization: { field: "organizationId", memberOf: "organization" },
      entity: { field: "legalEntityId", memberOf: "legal_entity" },
    },
  }),
});

const policy = definePolicy(permissions, {
  scopes: {
    organization: { key: "organizationId" },
    legal_entity: { key: "legalEntityId", within: "organization" },
  },
  subject: (user: { readonly id: string } | null) =>
    user === null ? null : { id: user.id },
  roles: [
    role("accountant", [allow([permissions.invoice.read])], {
      on: "legal_entity",
    }),
  ],
});

const accountant = {
  principal: {
    id: "u1",
    tenant: "T",
    memberships: [
      {
        scope: "legal_entity",
        id: "e1",
        within: { organization: "T" },
        roles: ["accountant"],
      },
    ],
  },
  context: {},
};

describe("requirePermission({ within })", () => {
  beforeAll(() => {
    vi.stubEnv("__NEXT_EXPERIMENTAL_AUTH_INTERRUPTS", "true");
  });

  afterAll(() => {
    vi.unstubAllEnvs();
  });

  const factory = createPermDock(policy, {
    subject: () => accountant,
    tenant: () => "T",
  });

  it("grants a page guard for the member's own entity", async () => {
    const granted = await factory.requirePermission(
      permissions.invoice.read,
      undefined,
      { within: { scope: "legal_entity", id: "e1" } },
    );
    expect(granted.outcome).toBe("granted");
  });

  it("refuses another entity and the unselected guard", async () => {
    await expect(
      factory.requirePermission(permissions.invoice.read, undefined, {
        within: { scope: "legal_entity", id: "e2" },
      }),
    ).rejects.toThrow(/forbidden|authInterrupts|403/iu);
    await expect(
      factory.requirePermission(permissions.invoice.read, undefined),
    ).rejects.toThrow(/forbidden|authInterrupts|403/iu);
  });
});
