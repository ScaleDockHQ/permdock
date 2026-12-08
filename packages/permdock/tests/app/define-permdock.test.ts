import { describe, expect, it } from "vitest";

import { definePermDock } from "../../src/app/index.ts";
import { permdockFor } from "../../src/better-supabase/index.ts";
import { appOf } from "../../src/core/app.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  instanceCache,
  memorySubjectCache,
  memoryVersionCache,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions({
  post: resource({ actions: ["read"] }),
});
const policy = definePolicy(permissions, {
  roles: [role("member", [allow(permissions.post.read)])],
  subject: (user: { id: string; roles: string[] } | null) => user,
});

describe(definePermDock, () => {
  it("is a policy that carries getPermDock, fromClaims, fromApiKey, sources and evict", async () => {
    const app = definePermDock(policy);
    expect(app.fingerprint).toBe(policy.fingerprint);
    expect(appOf(app)?.profile).toBe("prod");
    const permdock = await app.getPermDock({ id: "u1", roles: ["member"] });
    expect(permdock.can(permissions.post.read, { id: "p1" })).toBe(true);
    expect(Object.keys(app)).not.toContain("getPermDock");
  });

  it("maps verified claims through the claims option", async () => {
    const app = definePermDock(policy, {
      claims: { id: "user.id", roles: "user.roles" },
    });
    const granted = await app.fromClaims({
      user: { id: "u1", roles: ["member"] },
    });
    expect(granted.can(permissions.post.read, { id: "p1" })).toBe(true);
    const anonymous = await app.fromClaims({ user: { roles: ["member"] } });
    expect(anonymous.subject.principal).toBeNull();
    expect(anonymous.can(permissions.post.read, { id: "p1" })).toBe(false);
  });

  it("resolves an API key through credentials and answers anonymous for an unknown one", async () => {
    const app = definePermDock(policy, {
      credentials: { verifier: { verify: () => null } },
    });
    const permdock = await app.fromApiKey("pdk_nope_nope");
    expect(permdock.subject.principal).toBeNull();
    await expect(definePermDock(policy).fromApiKey("k")).rejects.toThrow(
      /credentials/u,
    );
  });

  it("evicts a principal from the instance, version and subject caches", async () => {
    const instances = instanceCache();
    const versions = memoryVersionCache({ maxStaleMs: 1000 });
    const subjects = memorySubjectCache();
    versions.seed("u1", 3);
    await subjects.seed({
      id: "u1",
      active: true,
      roles: [],
      memberships: [],
      customRoles: [],
      authzVersion: 3,
    });
    const app = definePermDock(policy, { instances, versions, subjects });
    await app.evict("u1");
    expect(await subjects.record("u1", 3)).toBeNull();
    expect(versions.stats().evictions).toBe(1);
    expect(instances.stats().evictions).toBe(1);
  });

  it("shares one sources object per version cache", () => {
    const versions = memoryVersionCache({ maxStaleMs: 1000 });
    const app = definePermDock(policy, { versions });
    expect(app.sources()).toBe(app.sources(versions));
    expect(app.sources(memoryVersionCache({ maxStaleMs: 1000 }))).not.toBe(
      app.sources(),
    );
  });

  it("feeds permdockFor the definition's caches and sources", async () => {
    const instances = instanceCache();
    const app = definePermDock(policy, { instances });
    const resolve = permdockFor({ policy: app });
    expect(resolve.sources().instances).toBe(instances);
    const subject = { principal: { id: "u1", roles: ["member"] }, context: {} };
    const permdock = await resolve(subject);
    expect(permdock.subject.principal?.id).toBe("u1");
  });

  describe("cache", () => {
    it("builds the version, instance and subject caches on one staleness window", () => {
      const app = definePermDock(policy, { cache: { maxStaleMs: 5000 } });
      const definition = appOf(app);
      expect(definition?.versions?.maxStaleMs).toBe(5000);
      expect(definition?.instances?.maxAgeMs).toBe(5000);
      expect(definition?.subjects).toBeDefined();
      expect(definition).not.toHaveProperty("cache");
      expect(app.sources().instances).toBe(definition?.instances);
    });

    it("builds nothing without the option", () => {
      const definition = appOf(definePermDock(policy));
      expect(definition?.versions).toBeUndefined();
      expect(definition?.instances).toBeUndefined();
      expect(definition?.subjects).toBeUndefined();
    });

    it("defaults the window to 30 seconds", () => {
      const definition = appOf(definePermDock(policy, { cache: {} }));
      expect(definition?.versions?.maxStaleMs).toBe(30_000);
      expect(definition?.instances?.maxAgeMs).toBe(30_000);
    });

    it("keeps a cache the app passes itself", () => {
      const versions = memoryVersionCache({ maxStaleMs: 1000 });
      const instances = instanceCache({ maxAgeMs: 2000 });
      const subjects = memorySubjectCache();
      const definition = appOf(
        definePermDock(policy, {
          cache: { maxStaleMs: 5000 },
          versions,
          instances,
          subjects,
        }),
      );
      expect(definition?.versions).toBe(versions);
      expect(definition?.instances).toBe(instances);
      expect(definition?.subjects).toBe(subjects);
    });

    it("writes seeded versions to the store and hands each write to waitUntil", async () => {
      const stored = new Map<string, { version: number; at: number }>();
      const pending: Promise<unknown>[] = [];
      const app = definePermDock(policy, {
        cache: {
          store: {
            get: (id) => stored.get(id),
            set: (id, version, at) => {
              stored.set(id, { version, at });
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
      appOf(app)?.versions?.seed("u1", 7);
      expect(pending).toHaveLength(1);
      await Promise.all(pending);
      expect(stored.get("u1")?.version).toBe(7);
      await app.evict("u1");
      await Promise.all(pending);
      expect(stored.has("u1")).toBe(false);
    });

    it("gives the subject cache the version cache, so a record behind the version does not answer", async () => {
      const app = definePermDock(policy, { cache: { maxStaleMs: 5000 } });
      const definition = appOf(app);
      await definition?.subjects?.seed({
        id: "u1",
        active: true,
        roles: [],
        memberships: [],
        customRoles: [],
        authzVersion: 3,
      });
      expect(
        await definition?.subjects?.record("u1", undefined),
      ).not.toBeNull();
      definition?.versions?.seed("u1", 4);
      expect(await definition?.subjects?.record("u1", undefined)).toBeNull();
    });

    it("keeps the caches on a definition bound to a client", () => {
      const app = definePermDock(policy, { cache: {}, sources: () => ({}) });
      const bound = app.forClient({});
      expect(appOf(bound)?.versions).toBe(appOf(app)?.versions);
      expect(appOf(bound)?.subjects).toBe(appOf(app)?.subjects);
    });
  });

  describe("seed", () => {
    const record = {
      id: "u1",
      active: true,
      roles: ["member"],
      memberships: [],
      customRoles: [],
      authzVersion: 3,
    } as const;
    const versionOf = (
      app: ReturnType<typeof definePermDock>,
      id: string,
    ): unknown =>
      appOf(app)?.versions?.current({ id }, () => undefined, { live: false });

    it("seeds the version and the subject record of a fresh read", async () => {
      const app = definePermDock(policy, { cache: {} });
      await app.seed({ subject: record, version: 3, fresh: true });
      expect(versionOf(app, "u1")).toBe(3);
      expect(await appOf(app)?.subjects?.record("u1", 3)).toStrictEqual(record);
    });

    it("seeds nothing from a read that is not fresh", async () => {
      const app = definePermDock(policy, { cache: {} });
      await app.seed({ subject: record, version: 3, fresh: false });
      expect(versionOf(app, "u1")).toBeUndefined();
      expect(await appOf(app)?.subjects?.record("u1", 3)).toBeNull();
    });

    it("takes the version of the subject record over the version beside it", async () => {
      const app = definePermDock(policy, { cache: {} });
      await app.seed({ subject: record, version: 2, fresh: true });
      expect(versionOf(app, "u1")).toBe(3);
    });

    it("seeds a version alone under the principal", async () => {
      const app = definePermDock(policy, { cache: {} });
      await app.seed({ principal: "u2", version: 9, fresh: true });
      expect(versionOf(app, "u2")).toBe(9);
      await app.seed({ version: 9, fresh: true });
      await app.seed({ principal: "u3", version: null, fresh: true });
      expect(versionOf(app, "u3")).toBeUndefined();
    });

    it("refuses the record of another user than the principal", async () => {
      const app = definePermDock(policy, { cache: {} });
      await app.seed({
        principal: "u2",
        subject: record,
        version: 5,
        fresh: true,
      });
      expect(versionOf(app, "u2")).toBe(5);
      expect(versionOf(app, "u1")).toBeUndefined();
      expect(await appOf(app)?.subjects?.record("u1", 3)).toBeNull();
    });

    it("ignores a version that is not a finite number and a subject that is no record", async () => {
      const app = definePermDock(policy, { cache: {} });
      await app.seed({
        principal: "u1",
        // @ts-expect-error a version from an untyped read
        version: "3",
        // @ts-expect-error a subject from an untyped read
        subject: "u1",
        fresh: true,
      });
      await app.seed({ principal: "u1", version: Number.NaN, fresh: true });
      expect(versionOf(app, "u1")).toBeUndefined();
    });

    it("resolves when a cache throws", async () => {
      const app = definePermDock(policy, {
        cache: {},
        subjects: {
          record: () => null,
          seed: () => Promise.reject(new Error("down")),
          evict: () => undefined,
        },
      });
      await expect(
        app.seed({ subject: record, fresh: true }),
      ).resolves.toBeUndefined();
      expect(versionOf(app, "u1")).toBe(3);
    });

    it("is a no-op for an app without caches, and works on a bound definition", async () => {
      await expect(
        definePermDock(policy).seed({
          subject: record,
          version: 3,
          fresh: true,
        }),
      ).resolves.toBeUndefined();
      const app = definePermDock(policy, { cache: {}, sources: () => ({}) });
      await app.forClient({}).seed({ subject: record, fresh: true });
      expect(versionOf(app, "u1")).toBe(3);
    });
  });

  describe("forClient", () => {
    type Client = { readonly name: string };
    const sourcesFor = (log: string[]) => (client: Client) => {
      log.push(client.name);
      return { memberships: { name: client.name, membershipsFor: () => [] } };
    };

    it("calls sources once per client and answers the same bound definition sources", () => {
      const log: string[] = [];
      const app = definePermDock(policy, { sources: sourcesFor(log) });
      const a: Client = { name: "a" };
      const b: Client = { name: "b" };
      expect(appOf(app.forClient(a))?.memberships).toBe(
        appOf(app.forClient(a))?.memberships,
      );
      expect(appOf(app.forClient(a))?.memberships).not.toBe(
        appOf(app.forClient(b))?.memberships,
      );
      expect(log).toStrictEqual(["a", "b"]);
    });

    it("answers the same bound definition for the same client", () => {
      const app = definePermDock(policy, { sources: sourcesFor([]) });
      const a: Client = { name: "a" };
      expect(app.forClient(a)).toBe(app.forClient(a));
      expect(app.forClient(a)).not.toBe(app.forClient({ name: "a" }));
    });

    it("binds memberships, keeps the caches and still builds instances", async () => {
      const instances = instanceCache();
      const app = definePermDock(policy, {
        instances,
        sources: sourcesFor([]),
      });
      const bound = app.forClient({ name: "a" });
      expect(appOf(bound)?.instances).toBe(instances);
      expect(bound.fingerprint).toBe(policy.fingerprint);
      const permdock = await bound.getPermDock({ id: "u1", roles: ["member"] });
      expect(permdock.can(permissions.post.read, { id: "p1" })).toBe(true);
      expect(bound.sources().memberships).toBeDefined();
      expect(app.sources().memberships).toBeUndefined();
    });

    it("feeds permdockFor the bound sources", () => {
      const app = definePermDock(policy, { sources: sourcesFor([]) });
      const resolve = permdockFor({ policy: app.forClient({ name: "a" }) });
      expect(resolve.sources().memberships).toBeDefined();
    });

    it("accepts a test double as the client", () => {
      const app = definePermDock(policy, {
        sources: (client: { readonly rpc: () => void }) => {
          client.rpc();
          return {};
        },
      });
      let calls = 0;
      app.forClient({
        rpc: () => {
          calls += 1;
        },
      });
      expect(calls).toBe(1);
    });

    it("throws a TypeError that names the option when sources is not set", () => {
      const app = definePermDock(policy);
      expect(() => app.forClient({})).toThrow(
        new TypeError(
          "PermDock: forClient needs the sources option of definePermDock",
        ),
      );
    });

    it("types the client from the sources option", () => {
      const app = definePermDock(policy, { sources: sourcesFor([]) });
      // @ts-expect-error the client has no name
      app.forClient({});
      expect(app.forClient({ name: "a" })).toBeDefined();
    });
  });
});
