import { describe, expect, it } from "vitest";

import type { SettingsSource } from "../../src/core/interfaces.ts";
import type { Subject } from "../../src/core/subject.ts";

import { stepUpOf } from "../../src/core/problem-details.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  getPermDock,
  getPermDockSync,
  memorySettingsSource,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  doc: resource({
    actions: ["read"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  roles: [role("member", [allow(permissions.doc.read)], { on: "tenant" })],
  subject: () => null,
});

const NOW = Math.floor(Date.now() / 1000);

function member(
  tenants: readonly string[],
  extra: {
    readonly assurance?: NonNullable<Subject["principal"]>["assurance"];
    readonly issuer?: string;
    readonly active?: string;
  } = {},
): Subject {
  return {
    principal: {
      id: "mia",
      ...(extra.issuer === undefined ? {} : { issuer: extra.issuer }),
      ...(extra.assurance === undefined ? {} : { assurance: extra.assurance }),
      tenant: extra.active ?? tenants[0] ?? "o1",
      roles: [],
      memberships: tenants.map((id) => ({
        scope: "tenant",
        id,
        roles: ["member"],
      })),
    },
    context: {},
  };
}

const settings = memorySettingsSource({
  o1: { authentication: { assurance: { aal: "aal2" } } },
});

describe("tenant authentication", () => {
  it("refuses a member at aal1 in can and decide, with a step-up hint", () => {
    const aal1 = getPermDockSync(
      policy,
      member(["o1"], { assurance: { acr: "aal1" }, active: "o1" }),
      { settings },
    );
    const row = { id: "d1", orgId: "o1" };
    expect(aal1.can(permissions.doc.read, row)).toBe(false);
    const decision = aal1.decide(permissions.doc.read, row);
    expect(decision).toMatchObject({
      outcome: "denied",
      denials: [{ reason: "insufficient-user-authentication" }],
    });
    expect(stepUpOf(decision)).toStrictEqual({ acrValues: ["aal2"] });
  });

  it("grants the same member at aal2", () => {
    const aal2 = getPermDockSync(
      policy,
      member(["o1"], { assurance: { acr: "aal2" }, active: "o1" }),
      { settings },
    );
    expect(aal2.can(permissions.doc.read, { id: "d1", orgId: "o1" })).toBe(
      true,
    );
  });

  it("leaves a tenant without the setting alone", () => {
    const aal1 = getPermDockSync(
      policy,
      member(["o1", "o2"], { assurance: { acr: "aal1" }, active: "o2" }),
      { settings },
    );
    expect(aal1.can(permissions.doc.read, { id: "d2", orgId: "o2" })).toBe(
      true,
    );
    expect(aal1.can(permissions.doc.read, { id: "d1", orgId: "o1" })).toBe(
      false,
    );
  });

  it("checks amr and maxAge, and reports them in the hint", () => {
    const strict = memorySettingsSource({
      o1: {
        authentication: {
          assurance: { aal: "aal2", amr: ["totp"], maxAge: 600 },
        },
      },
    });
    const row = { id: "d1", orgId: "o1" };
    const ok = getPermDockSync(
      policy,
      member(["o1"], {
        assurance: { acr: "aal2", amr: ["totp", "mfa"], authTime: NOW - 60 },
      }),
      { settings: strict },
    );
    expect(ok.can(permissions.doc.read, row)).toBe(true);
    const stale = getPermDockSync(
      policy,
      member(["o1"], {
        assurance: { acr: "aal2", amr: ["totp"], authTime: NOW - 7200 },
      }),
      { settings: strict },
    );
    const decision = stale.decide(permissions.doc.read, row);
    expect(decision.outcome).toBe("denied");
    expect(stepUpOf(decision)).toStrictEqual({
      acrValues: ["aal2"],
      maxAge: 600,
    });
    const noAmr = getPermDockSync(
      policy,
      member(["o1"], { assurance: { acr: "aal2", authTime: NOW } }),
      { settings: strict },
    );
    expect(noAmr.can(permissions.doc.read, row)).toBe(false);
  });

  it("requires a listed issuer for sso", () => {
    const sso = memorySettingsSource({
      o1: { authentication: { sso: { issuers: ["https://idp.example.com"] } } },
    });
    const row = { id: "d1", orgId: "o1" };
    expect(
      getPermDockSync(
        policy,
        member(["o1"], { issuer: "https://idp.example.com" }),
        { settings: sso },
      ).can(permissions.doc.read, row),
    ).toBe(true);
    expect(
      getPermDockSync(policy, member(["o1"], { issuer: "https://other" }), {
        settings: sso,
      }).can(permissions.doc.read, row),
    ).toBe(false);
    expect(
      getPermDockSync(policy, member(["o1"]), { settings: sso }).can(
        permissions.doc.read,
        row,
      ),
    ).toBe(false);
  });

  it("denies when the source throws or answers an unreadable rule", async () => {
    const row = { id: "d1", orgId: "o1" };
    const throwing: SettingsSource = {
      settingsFor: () => {
        throw new Error("down");
      },
    };
    const rejecting: SettingsSource = {
      settingsFor: () => Promise.reject(new Error("down")),
    };
    const malformed: SettingsSource = {
      // SAFETY: a deliberately malformed rule, as a database row might hold.
      settingsFor: () =>
        ({ authentication: { assurance: { aal: "aal9" } } }) as never,
    };
    const aal2 = member(["o1"], { assurance: { acr: "aal2" } });
    expect(
      getPermDockSync(policy, aal2, { settings: throwing }).can(
        permissions.doc.read,
        row,
      ),
    ).toBe(false);
    expect(
      (await getPermDock(policy, aal2, { settings: rejecting })).can(
        permissions.doc.read,
        row,
      ),
    ).toBe(false);
    expect(
      getPermDockSync(policy, aal2, { settings: malformed }).can(
        permissions.doc.read,
        row,
      ),
    ).toBe(false);
  });

  it("never grants: no setting changes nothing, and a satisfied rule adds no access", () => {
    const outsider = getPermDockSync(
      policy,
      member(["o2"], { assurance: { acr: "aal2" } }),
      { settings },
    );
    expect(outsider.can(permissions.doc.read, { id: "d1", orgId: "o1" })).toBe(
      false,
    );
    expect(
      getPermDockSync(
        policy,
        member(["o1"], { assurance: { acr: "aal1" } }),
      ).can(permissions.doc.read, { id: "d1", orgId: "o1" }),
    ).toBe(true);
  });
});

describe("tenant authentication in snapshots", () => {
  it("lists no grants for a tenant the member's sign-in misses", () => {
    const row = { id: "d1", orgId: "o1" };
    const aal1 = getPermDockSync(
      policy,
      member(["o1"], { assurance: { acr: "aal1" } }),
      { settings },
    );
    const aal2 = getPermDockSync(
      policy,
      member(["o1"], { assurance: { acr: "aal2" } }),
      { settings },
    );
    expect(aal1.grantedPermissions({ tenant: "o1" })).toStrictEqual([]);
    expect(
      aal2.grantedPermissions({ tenant: "o1" }).map((leaf) => leaf.key),
    ).toStrictEqual(["doc.read"]);
    expect(aal2.can(permissions.doc.read, row)).toBe(true);
    const snapshot = aal1.snapshot({ tenants: "all" });
    expect(JSON.stringify(snapshot)).not.toContain("doc.read");
  });
});
