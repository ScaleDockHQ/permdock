import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Principal, PrincipalSource } from "../../src/index.ts";

import { eveSubscriptionAuthorization } from "../../src/better-supabase/index.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  defineRoles,
  resource,
  role,
} from "../../src/index.ts";

const ORG_1 = "11111111-1111-4111-8111-111111111111";
const ORG_2 = "22222222-2222-4222-8222-222222222222";

const Deal = z.object({
  id: z.string(),
  organization_id: z.string(),
  owner_id: z.string(),
  title: z.string(),
});

const permissions = definePermissions({
  deal: resource(Deal, {
    id: "id",
    actions: ["read"],
    relations: {
      organization: { field: "organization_id", memberOf: "organization" },
    },
  }),
});

const roles = defineRoles({ viewer: { on: "organization" } });

const policy = definePolicy(
  { permissions, roles },
  {
    scopes: { organization: { key: "organization_id" } },
    // SAFETY: eveSubscriptionAuthorization always passes a Principal or null.
    subject: (user: unknown) => user as never,
    roles: [
      role(roles.viewer, [allow(permissions.deal.read)], {
        on: "organization",
      }),
    ],
  },
);

const principalWith = (
  id: string,
  memberships: readonly {
    readonly scope: string;
    readonly id: string;
    readonly roles: readonly string[];
  }[],
): Principal => ({ id, kind: "user", memberships });

/**
 * Mirrors better-supabase's `supabaseSubscriptions` scope normalisation and
 * subscribe/delivery authorization lifecycle so the integration test exercises
 * the exact `authorization.canRead` contract without coupling to eve's
 * runtime.
 */
function createEveSubscriptionHarness(
  authorization: ReturnType<typeof eveSubscriptionAuthorization>,
  events: readonly { readonly type: string; readonly table?: string }[],
) {
  const byType = new Map(events.map((e) => [e.type, e]));
  const tableOf = (type: string): string => {
    const event = byType.get(type);
    return event?.table ?? type.split(".")[0] ?? type;
  };

  return {
    async onSubscribe(input: {
      readonly auth: {
        readonly principalId: string;
        readonly attributes: Readonly<Record<string, unknown>>;
      } | null;
      readonly subscription: {
        readonly event: string;
        readonly input: Readonly<Record<string, unknown>>;
      };
    }): Promise<{ readonly input: Readonly<Record<string, string>> }> {
      if (input.auth === null) {
        throw new Error("Unauthenticated");
      }
      const authTenant = input.auth.attributes["tenantId"];
      const requestedTenant = input.subscription.input["tenant"];
      if (
        typeof authTenant !== "string" ||
        typeof requestedTenant !== "string" ||
        authTenant !== requestedTenant
      ) {
        throw new Error("Tenant mismatch");
      }
      const subject =
        typeof input.subscription.input["subject"] === "string"
          ? input.subscription.input["subject"]
          : undefined;
      const normalised: Readonly<Record<string, string>> =
        subject === undefined
          ? { tenant: requestedTenant }
          : { tenant: requestedTenant, subject };
      const allowed = await authorization.canRead({
        principalId: input.auth.principalId,
        tenant: requestedTenant,
        table: tableOf(input.subscription.event),
        ...(subject === undefined ? {} : { subject }),
      });
      if (!allowed) {
        throw new Error("Forbidden");
      }
      return { input: normalised };
    },

    async onEvent(input: {
      readonly auth: {
        readonly principalId: string;
        readonly attributes: Readonly<Record<string, unknown>>;
      } | null;
      readonly event: {
        readonly name: string;
        readonly id: string;
        readonly data: Readonly<Record<string, unknown>>;
      };
      readonly subscription: {
        readonly event: string;
        readonly input: Readonly<Record<string, unknown>>;
      };
    }): Promise<string | null> {
      if (input.auth === null) {
        return null;
      }
      const authTenant = input.auth.attributes["tenantId"];
      const scopeTenant = input.subscription.input["tenant"];
      if (
        typeof authTenant !== "string" ||
        typeof scopeTenant !== "string" ||
        authTenant !== scopeTenant
      ) {
        return null;
      }
      const subject =
        typeof input.subscription.input["subject"] === "string"
          ? input.subscription.input["subject"]
          : undefined;
      const allowed = await authorization.canRead({
        principalId: input.auth.principalId,
        tenant: scopeTenant,
        table: tableOf(input.subscription.event),
        ...(subject === undefined ? {} : { subject }),
      });
      if (!allowed) {
        return null;
      }
      return `${input.event.name}:${input.event.id}`;
    },
  };
}

describe("eveSubscriptionAuthorization (better-supabase Eve authorization.canRead)", () => {
  it("resolves current permissions on subscribe and delivery, preserving normalised scope, and drops messages after revocation", async () => {
    const store = new Map<string, Principal>([
      [
        "u1",
        principalWith("u1", [
          { scope: "organization", id: ORG_1, roles: ["viewer"] },
        ]),
      ],
    ]);

    const principals: PrincipalSource = {
      principal: (id) => store.get(id) ?? null,
    };

    const deals = new Map<string, z.infer<typeof Deal>>([
      [
        "deal-1",
        {
          id: "deal-1",
          organization_id: ORG_1,
          owner_id: "u1",
          title: "Acme Renewal",
        },
      ],
      [
        "deal-other",
        {
          id: "deal-other",
          organization_id: ORG_2,
          owner_id: "u2",
          title: "Other Tenant Deal",
        },
      ],
    ]);

    const authorization = eveSubscriptionAuthorization({
      policy,
      principals,
      tables: { deals: permissions.deal.read },
      row: (input) =>
        input.subject === undefined
          ? {
              id: "*",
              organization_id: input.tenant,
              owner_id: input.principalId,
              title: "",
            }
          : (deals.get(input.subject) ?? null),
    });

    const harness = createEveSubscriptionHarness(authorization, [
      { type: "deal.updated", table: "deals" },
    ]);

    const auth = { principalId: "u1", attributes: { tenantId: ORG_1 } };

    // 1. Subscribe with subject preserves normalised { tenant, subject } scope
    const subscribed = await harness.onSubscribe({
      auth,
      subscription: {
        event: "deal.updated",
        input: { tenant: ORG_1, subject: "deal-1", extra: "ignored" },
      },
    });
    expect(subscribed.input).toStrictEqual({
      tenant: ORG_1,
      subject: "deal-1",
    });

    // 2. Delivery succeeds while u1 holds viewer in ORG_1
    const first = await harness.onEvent({
      auth,
      event: { name: "deal.updated", id: "evt-1", data: { id: "deal-1" } },
      subscription: { event: "deal.updated", input: subscribed.input },
    });
    expect(first).toBe("deal.updated:evt-1");

    // 3. Revoke u1's membership in ORG_1 between subscribe and delivery
    store.set("u1", principalWith("u1", []));

    // 4. Subsequent delivery re-checks current permissions and drops the message (null)
    const afterRevocation = await harness.onEvent({
      auth,
      event: { name: "deal.updated", id: "evt-2", data: { id: "deal-1" } },
      subscription: { event: "deal.updated", input: subscribed.input },
    });
    expect(afterRevocation).toBeNull();
  });

  it("denies tenant mismatch on subscribe, delivery, and cross-tenant subject rows", async () => {
    const principals: PrincipalSource = {
      principal: (id) =>
        id === "u1"
          ? principalWith("u1", [
              { scope: "organization", id: ORG_1, roles: ["viewer"] },
            ])
          : null,
    };

    const authorization = eveSubscriptionAuthorization({
      policy,
      principals,
      tables: { deals: permissions.deal.read },
      row: (input) =>
        input.subject === "deal-org-2"
          ? {
              id: "deal-org-2",
              organization_id: ORG_2,
              owner_id: "u2",
              title: "Secret",
            }
          : {
              id: input.subject ?? "*",
              organization_id: input.tenant,
              owner_id: "u1",
              title: "OK",
            },
    });

    // Direct canRead in a tenant u1 does not belong to
    await expect(
      authorization.canRead({
        principalId: "u1",
        tenant: ORG_2,
        table: "deals",
      }),
    ).resolves.toBe(false);

    // Direct canRead for a subject row belonging to ORG_2 while scoped to ORG_1
    await expect(
      authorization.canRead({
        principalId: "u1",
        tenant: ORG_1,
        table: "deals",
        subject: "deal-org-2",
      }),
    ).resolves.toBe(false);

    // Harness denies subscribe and drops delivery on tenant mismatch
    const harness = createEveSubscriptionHarness(authorization, [
      { type: "deal.updated", table: "deals" },
    ]);
    await expect(
      harness.onSubscribe({
        auth: { principalId: "u1", attributes: { tenantId: ORG_2 } },
        subscription: { event: "deal.updated", input: { tenant: ORG_2 } },
      }),
    ).rejects.toThrow("Forbidden");

    await expect(
      harness.onEvent({
        auth: { principalId: "u1", attributes: { tenantId: ORG_1 } },
        event: { name: "deal.updated", id: "evt-3", data: {} },
        subscription: { event: "deal.updated", input: { tenant: ORG_2 } },
      }),
    ).resolves.toBeNull();
  });

  it("fails closed on unmapped tables, missing principals, and thrown errors", async () => {
    const errors: unknown[] = [];
    const principals: PrincipalSource = {
      principal: (id) => {
        if (id === "boom") {
          throw new Error("principal store down");
        }
        return id === "u1"
          ? principalWith("u1", [
              { scope: "organization", id: ORG_1, roles: ["viewer"] },
            ])
          : null;
      },
    };

    const authorization = eveSubscriptionAuthorization({
      policy,
      principals,
      tables: { deals: permissions.deal.read },
      onError: (error) => {
        errors.push(error);
      },
    });

    await expect(
      authorization.canRead({
        principalId: "u1",
        tenant: ORG_1,
        table: "invoices",
      }),
    ).resolves.toBe(false);

    await expect(
      authorization.canRead({
        principalId: "missing",
        tenant: ORG_1,
        table: "deals",
      }),
    ).resolves.toBe(false);

    await expect(
      authorization.canRead({
        principalId: "boom",
        tenant: ORG_1,
        table: "deals",
      }),
    ).resolves.toBe(false);
    expect(errors).toHaveLength(1);
  });
});
