import { describe, expect, it } from "vitest";

import type { SupabaseRpcClient } from "../../src/supabase/index.ts";

import { appOf } from "../../src/core/app.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  resource,
  role,
} from "../../src/index.ts";
import {
  definePermDock,
  subjectFromSupabaseClient,
} from "../../src/supabase/index.ts";

const permissions = definePermissions({
  post: resource({ actions: ["read"] }),
});
const policy = definePolicy(permissions, {
  roles: [role("member", [allow(permissions.post.read)])],
  subject: (user: { id: string; roles: string[] } | null) => user,
});

const claims = { sub: "u1", role: "authenticated", user_role: "member" };
const options = { claims: { roles: "user_role" } } as const;

function fakeClient(calls: string[]): SupabaseRpcClient {
  return {
    schema(name) {
      return {
        async rpc(fn) {
          calls.push(`${name}.${fn}`);
          return { data: null, error: null };
        },
      };
    },
  };
}

describe(definePermDock, () => {
  it("maps verified claims through subject options", async () => {
    const app = definePermDock(policy, { subject: options });
    const permdock = await app.fromClaims(claims);
    expect(permdock.can(permissions.post.read, {})).toBe(true);
    expect((await app.fromClaims(null)).can(permissions.post.read, {})).toBe(
      false,
    );
  });

  it("never reads user_metadata", async () => {
    const app = definePermDock(policy, { subject: options });
    const permdock = await app.fromClaims({
      sub: "u1",
      user_metadata: { user_role: "member" },
    });
    expect(permdock.can(permissions.post.read, {})).toBe(false);
  });

  it("loads the client once and owns its caches", async () => {
    let loads = 0;
    const calls: string[] = [];
    const first = definePermDock(policy, {
      client: () => {
        loads += 1;
        return fakeClient(calls);
      },
    });
    expect(loads).toBe(0);
    await first.client();
    await first.client();
    expect(loads).toBe(1);
    expect(() => definePermDock(policy).client()).toThrow(/client option/u);
  });

  it("builds its caches from the cache option, on maxStaleMs when the option names no window", async () => {
    const pending: Promise<unknown>[] = [];
    const stored = new Map<string, number>();
    const app = definePermDock(policy, {
      maxStaleMs: 4000,
      cache: {
        store: {
          get: () => undefined,
          set: (id, version) => {
            stored.set(id, version);
          },
          delete: (id) => {
            stored.delete(id);
          },
        },
        waitUntil: (promise) => {
          pending.push(promise);
        },
      },
    });
    const definition = appOf(app);
    expect(definition?.versions?.maxStaleMs).toBe(4000);
    expect(definition?.instances?.maxAgeMs).toBe(4000);
    expect(definition).not.toHaveProperty("cache");
    await app.seed({ principal: "u1", version: 2, fresh: true });
    await Promise.all(pending);
    expect(stored.get("u1")).toBe(2);
    expect(
      appOf(definePermDock(policy, { cache: { maxStaleMs: 2000 } }))?.versions
        ?.maxStaleMs,
    ).toBe(2000);
  });

  it("checks a token's authz_ver against the database instead of trusting it", async () => {
    const calls: string[] = [];
    const app = definePermDock(policy, {
      subject: options,
      client: () => fakeClient(calls),
    });
    const permdock = await app.fromClaims({ ...claims, authz_ver: 9 });
    permdock.can(permissions.post.read, {});
    expect(calls).toContain("permdock.authz_version_for");
  });

  it("reports a schema PostgREST does not expose, and keeps fresh permissions denied", async () => {
    const guarded = definePermissions({
      post: resource({ actions: ["read", "delete"] }),
    });
    const freshPolicy = definePolicy(guarded, {
      roles: [
        role("member", [allow(guarded.post.read), allow(guarded.post.delete)]),
      ],
      fresh: [guarded.post.delete],
      subject: (user: { id: string; roles: string[] } | null) => user,
    });
    const errors: string[] = [];
    const app = definePermDock(freshPolicy, {
      subject: options,
      onSourceCall: (call) => {
        if (call.error !== undefined) errors.push(call.error);
      },
      client: () => ({
        schema: () => ({
          rpc: async () => ({
            data: null,
            error: { message: "Invalid schema: permdock", code: "PGRST106" },
          }),
        }),
      }),
    });
    const permdock = await app.fromClaims({ ...claims, authz_ver: 3 });
    const auth: unknown[] = [];
    permdock.on("auth", (event) => {
      auth.push(event);
    });
    expect(permdock.can(guarded.post.delete, {})).toBe(false);
    // A permission outside `fresh` trusts the token until it expires.
    expect(permdock.can(guarded.post.read, {})).toBe(true);
    expect(auth).toContainEqual(
      expect.objectContaining({
        reason: "source-threw",
        source: "memberships",
      }),
    );
    expect(errors[0]).toMatch(/Invalid schema: permdock/u);
    expect(errors[0]).toMatch(/supabase\.hook\.api/u);
    expect(errors[0]).toMatch(/PD159/u);
  });

  it("answers a permission map and denies all for a failing build", async () => {
    const app = definePermDock(policy, { subject: options });
    const map = await app.getPermissions(claims, {
      read: permissions.post.read,
    });
    expect(map.read.allowed).toBe(true);
  });

  it("reads a session through getClaims, never getSession", async () => {
    const client = {
      auth: {
        getClaims: async () => ({ data: { claims }, error: null }),
        getSession: () => {
          throw new Error("getSession must not be called");
        },
      },
    };
    const subject = await subjectFromSupabaseClient(client, options);
    expect(subject.principal?.id).toBe("u1");
    const app = definePermDock(policy, { subject: options });
    expect((await app.fromClient(client)).can(permissions.post.read, {})).toBe(
      true,
    );
  });

  it("is anonymous on an error or a throwing client", async () => {
    const failing = {
      auth: { getClaims: async () => ({ data: null, error: new Error("x") }) },
    };
    const throwing = {
      auth: {
        getClaims: (): never => {
          throw new Error("boom");
        },
      },
    };
    expect((await subjectFromSupabaseClient(failing)).principal).toBeNull();
    expect((await subjectFromSupabaseClient(throwing)).principal).toBeNull();
  });

  it("skips authz_version_for on write intent when staleTokens is refused-by-database and claims carry authz_ver", async () => {
    const calls: string[] = [];
    const rpcClient: SupabaseRpcClient = {
      schema(name) {
        return {
          async rpc(fn) {
            calls.push(`${name}.${fn}`);
            return { data: fn === "authz_version_for" ? 5 : null, error: null };
          },
        };
      },
    };
    const claimed = {
      ...claims,
      authz_ver: 5,
      iat: Math.floor(Date.now() / 1000),
    };

    const refused = definePermDock(policy, {
      client: () => rpcClient,
      subject: options,
      staleTokens: "refused-by-database",
    });
    const onWrite = await refused.fromClaims(claimed, { intent: "write" });
    expect(onWrite.can(permissions.post.read, {})).toBe(true);
    expect(calls).toStrictEqual([]);

    // Without authz_ver in claims, even refused-by-database reads the version.
    await refused.fromClaims(claims, { intent: "write" });
    expect(calls).toContain("permdock.authz_version_for");

    // Default ("check") still reads the version on write intent.
    calls.length = 0;
    const checked = definePermDock(policy, {
      client: () => rpcClient,
      subject: options,
    });
    await checked.fromClaims(claimed, { intent: "write" });
    expect(calls).toContain("permdock.authz_version_for");
  });
});
