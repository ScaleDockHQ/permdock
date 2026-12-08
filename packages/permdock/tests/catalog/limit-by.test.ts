import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { ScanResult } from "../../src/cli/types.ts";

import {
  parsePushedPolicy,
  policyFromCatalog,
  pushedPolicy,
} from "../../src/catalog/index.ts";
import { parseCatalog } from "../../src/catalog/parse.ts";
import { buildCatalog } from "../../src/cli/catalog-doc.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  getPermDockSync,
  limits,
  memoryLimitStore,
  resource,
  role,
} from "../../src/index.ts";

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

const permissions = definePermissions({
  report: resource(z.object({ id: z.string() }), {
    id: "id",
    actions: ["export"],
  }),
});

type User = { readonly id: string; readonly roles: readonly string[] };

const policy = definePolicy(permissions, {
  roles: [
    role("member", [
      allow(permissions.report.export, {
        limit: { count: 1, per: 3600, by: "actor" },
      }),
    ]),
  ],
  subject: (user: User) => user,
});

describe("limit.by in the catalog and the pushed policy", () => {
  const catalog = JSON.parse(
    JSON.stringify(
      buildCatalog(permissions, scan, "2026-10-01T00:00:00Z", policy),
    ),
  );
  const pushed = JSON.parse(JSON.stringify(pushedPolicy(policy)));

  it("writes by on the grant's limit in both documents", () => {
    expect(parseCatalog(catalog).grants?.[0]?.limit).toStrictEqual({
      count: 1,
      per: 3600,
      by: "actor",
    });
    expect(parsePushedPolicy(pushed).grants[0]?.limit).toStrictEqual({
      count: 1,
      per: 3600,
      by: "actor",
    });
  });

  it("rejects a by outside the three values", () => {
    const bad = structuredClone(pushed);
    bad.grants[0].limit.by = "tenant";
    expect(() => parsePushedPolicy(bad)).toThrow(/limit/u);
    const badCatalog = structuredClone(catalog);
    badCatalog.grants[0].limit.by = "tenant";
    expect(() => parseCatalog(badCatalog)).toThrow(/limit/u);
  });

  it("counts per actor in a policy rebuilt from the documents", () => {
    const rebuilt = policyFromCatalog(catalog, pushed, {
      subject: (user: User) => user,
    });
    const store = memoryLimitStore();
    const decide = (actor: string | undefined) => {
      const permdock = getPermDockSync(
        rebuilt,
        { id: "u1", roles: ["member"] },
        {
          limits: limits(store),
          ...(actor === undefined
            ? {}
            : {
                actor: { id: actor, kind: "agent" as const },
                delegation: { scopes: [permissions.report.export.scope] },
              }),
        },
      );
      const decision = permdock.decide(
        // SAFETY: the rebuilt policy declares report.export under the same key.
        permissions.report.export as never,
        // SAFETY: the rebuilt policy types no row; the limit reads none.
        { id: "r1" } as never,
      );
      return decision.outcome === "denied"
        ? decision.denials[0]?.reason
        : decision.outcome;
    };
    expect(decide("bot-a")).toBe("granted");
    expect(decide("bot-a")).toBe("limit");
    expect(decide("bot-b")).toBe("granted");
    expect(decide(undefined)).toBe("limit-unavailable");
  });
});
