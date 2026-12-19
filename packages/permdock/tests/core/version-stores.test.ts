import type { RuntimeCache } from "@vercel/functions";

import { describe, expect, expectTypeOf, it } from "vitest";

import type { QueryableLike, RuntimeCacheLike } from "../../src/index.ts";

import {
  memoryVersionCache,
  postgresCacheVersionStore,
  runtimeCacheVersionStore,
} from "../../src/index.ts";
import { testVersionStore } from "../../src/testing/index.ts";

function mapCache(): RuntimeCacheLike {
  const data = new Map<string, unknown>();
  return {
    get: (key) => data.get(key),
    set: (key, value) => {
      data.set(key, value);
    },
    delete: (key) => {
      data.delete(key);
    },
  };
}

describe("a runtime cache version store", () => {
  testVersionStore(runtimeCacheVersionStore(mapCache()));

  it("is type-compatible with @vercel/functions RuntimeCache", () => {
    expectTypeOf<RuntimeCache>().toExtend<RuntimeCacheLike>();
    const accept = (cache: RuntimeCache) => runtimeCacheVersionStore(cache);
    expect(accept).toBeTypeOf("function");
  });

  it("treats a value of another shape as a miss", async () => {
    const cache = mapCache();
    await cache.set("permdock:authz-version:u", 4);
    expect(await runtimeCacheVersionStore(cache).get("u")).toBeUndefined();
  });

  it("handles long (>256 char), Unicode and delimiter-containing ids without violating Runtime Cache tag constraints", async () => {
    const data = new Map<string, unknown>();
    const ttls: (number | undefined)[] = [];
    const strictVercelCache: RuntimeCacheLike = {
      get: (key) => data.get(key) ?? null,
      set: (key, value, options) => {
        for (const tag of options?.tags ?? []) {
          if (Buffer.byteLength(tag, "utf8") > 256) {
            throw new Error(`tag exceeds 256 bytes: ${String(tag.length)}`);
          }
          if (/[^\u0021-\u007E]|[,;\s]/u.test(tag)) {
            throw new Error(`tag contains disallowed characters: ${tag}`);
          }
        }
        ttls.push(options?.ttl);
        data.set(key, value);
      },
      delete: (key) => {
        data.delete(key);
      },
    };

    const store = runtimeCacheVersionStore(strictVercelCache, {
      ttlSeconds: 45,
    });
    const ids = [
      `user:${"a".repeat(300)}`,
      "user:日本語:🚀:ümlaut",
      "urn:org,team;user name\t\n:42",
    ];

    for (const [index, id] of ids.entries()) {
      await store.set(id, index + 1, 1000 + index);
      expect(await store.get(id)).toStrictEqual({
        version: index + 1,
        at: 1000 + index,
      });
      await store.delete(id);
      expect(await store.get(id)).toBeUndefined();
    }
    expect(ttls).toStrictEqual([45, 45, 45]);
  });
});

describe("a Postgres version store", () => {
  it("refuses a table name that is not an identifier", () => {
    const db: QueryableLike = { query: () => Promise.resolve({ rows: [] }) };
    expect(() => postgresCacheVersionStore(db, "a; drop table b")).toThrow(
      TypeError,
    );
  });

  it("reads the stored version and its time", async () => {
    const calls: unknown[][] = [];
    const db: QueryableLike = {
      query: (_text, values) => {
        calls.push([...(values ?? [])]);
        return Promise.resolve({ rows: [{ version: 3, at: 10 }] });
      },
    };
    const store = postgresCacheVersionStore(db, "private.authz_versions");
    expect(await store.get("u")).toStrictEqual({ version: 3, at: 10 });
    await store.set("u", 4, 20);
    await store.delete("u");
    expect(calls).toStrictEqual([["u"], ["u", 4, 20], ["u"]]);
  });
});

describe("memoryVersionCache with a shared store", () => {
  it("hands each background write and delete to waitUntil", async () => {
    const written: string[] = [];
    const handed: Promise<unknown>[] = [];
    const versions = memoryVersionCache({
      shared: {
        get: () => undefined,
        set: async (id, version) => {
          await Promise.resolve();
          written.push(`set ${id} ${String(version)}`);
        },
        delete: async (id) => {
          await Promise.resolve();
          written.push(`delete ${id}`);
        },
      },
      waitUntil: (promise) => {
        handed.push(promise);
      },
    });

    versions.seed("u1", 4);
    versions.evict("u1");

    expect(handed).toHaveLength(2);
    await Promise.all(handed);
    expect(written).toStrictEqual(["set u1 4", "delete u1"]);
  });

  it("keeps reading when the shared write rejects", async () => {
    const handed: Promise<unknown>[] = [];
    const versions = memoryVersionCache({
      shared: {
        get: () => undefined,
        set: () => Promise.reject(new Error("store down")),
        delete: () => undefined,
      },
      waitUntil: (promise) => {
        handed.push(promise);
      },
    });

    versions.seed("u1", 2);

    await expect(Promise.all(handed)).resolves.toBeDefined();
    expect(await versions.current({ id: "u1" }, () => 9, { live: false })).toBe(
      2,
    );
  });
});
