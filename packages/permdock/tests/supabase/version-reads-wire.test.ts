import type { FakeRequest } from "better-supabase/testing";

import { createFakePostgrest } from "better-supabase/testing";
import { describe, expect, it } from "vitest";

import {
  claimsFirst,
  getPermDock,
  memoryVersionCache,
} from "../../src/index.ts";
import { postgrestSources } from "../../src/supabase/index.ts";
import { permissions, policy } from "../fixtures/named-scopes.ts";

/**
 * The version reads of `postgrestSources` through the real supabase-js client,
 * answered at the `fetch` level by better-supabase's `createFakePostgrest`. A
 * stub of `schema().rpc()` hands `postgrestSources` an error object of the
 * test's own shape; here supabase-js builds it from PostgREST's status and
 * body, so the `code` the fallback reads is the one an app sees.
 */

const asset = { id: "a1", organization_id: "acme", customer_id: "c1" };

const principal = {
  id: "u1",
  tenant: "acme",
  memberships: [{ scope: "organization", id: "acme", roles: ["auditor"] }],
  authzVersion: 4,
  customRolesVersion: 7,
  issuedAt: 0,
};

const ROW = {
  id: "u1",
  active: true,
  roles: [],
  memberships: [{ scope: "organization", id: "acme", roles: ["auditor"] }],
  customRoles: [
    {
      name: "auditor",
      tenant: "acme",
      scope: "organization",
      grants: [{ permission: "asset.read" }],
    },
  ],
  customRolesVersions: { acme: 7 },
  authzVersion: 4,
};

type Combined = {
  readonly status: number;
  readonly error: { readonly message: string; readonly code: string };
};

function database(combined: Combined | "present") {
  const fake = createFakePostgrest((request: FakeRequest) => {
    const fn = request.path.replace(/^\/rpc\//u, "");
    if (fn === "authz_versions_for") {
      return combined === "present"
        ? { data: { authz: 4, custom_roles: 7 } }
        : { status: combined.status, error: combined.error };
    }
    if (fn === "authz_version_for") {
      return { data: 4 };
    }
    if (fn === "custom_roles_version_for") {
      return { data: 7 };
    }
    return { data: ROW };
  });
  const calls = (): readonly string[] =>
    fake.requests.map((request) => request.path.replace(/^\/rpc\//u, ""));
  return { client: fake.client(), calls, requests: fake.requests };
}

async function page(
  sources: ReturnType<typeof postgrestSources>,
): Promise<void> {
  const user = { principal, context: {} };
  for (const intent of ["read", "database-write"] as const) {
    const permdock = await getPermDock(policy, user, {
      tenant: "acme",
      intent,
      memberships: claimsFirst(sources.memberships, {
        onStale: "reread",
        versions: memoryVersionCache({ maxStaleMs: 0 }),
      }),
      customRoles: sources.customRoles(user.principal),
    });
    expect(permdock.can(permissions.asset.read, asset)).toBe(true);
  }
}

const combinedCalls = (calls: readonly string[]): number =>
  calls.filter((call) => call === "authz_versions_for").length;

describe("postgrestSources over supabase-js and a PostgREST wire fake", () => {
  it("calls the permdock schema's functions with a POST", async () => {
    const db = database("present");
    await page(postgrestSources(db.client, { policy }));
    expect(db.requests.length).toBeGreaterThan(0);
    for (const request of db.requests) {
      expect(request.method).toBe("POST");
      expect(request.schema).toBe("permdock");
    }
    expect(db.calls()).toContain("authz_versions_for");
  });

  it("stops calling the combined function after PostgREST answers 404 PGRST202", async () => {
    const db = database({
      status: 404,
      error: {
        message:
          "Could not find the function permdock.authz_versions_for(p_user_id) in the schema cache",
        code: "PGRST202",
      },
    });
    const sources = postgrestSources(db.client, { policy });
    await page(sources);
    await page(sources);
    expect(combinedCalls(db.calls())).toBe(1);
    expect(db.calls()).toContain("custom_roles_version_for");
  });

  it("stops calling the combined function after Postgres 42883", async () => {
    const db = database({
      status: 404,
      error: {
        message: "function permdock.authz_versions_for(uuid) does not exist",
        code: "42883",
      },
    });
    const sources = postgrestSources(db.client, { policy });
    await page(sources);
    await page(sources);
    expect(combinedCalls(db.calls())).toBe(1);
  });

  it("keeps the combined function after a 503 from PostgREST", async () => {
    const db = database({
      status: 503,
      error: { message: "upstream timed out", code: "PGRST003" },
    });
    const sources = postgrestSources(db.client, { policy });
    await page(sources);
    await page(sources);
    expect(combinedCalls(db.calls())).toBeGreaterThan(1);
  });
});
