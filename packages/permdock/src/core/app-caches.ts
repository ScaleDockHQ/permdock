import type { InstanceCache } from "./instance-cache.ts";
import type { SubjectCache } from "./subject-cache.ts";
import type { VersionCache, VersionStore } from "./version-cache.ts";

import { compact } from "./compact.ts";
import { instanceCache } from "./instance-cache.ts";
import { memorySubjectCache } from "./subject-cache.ts";
import { memoryVersionCache } from "./version-cache.ts";

/**
 * The `cache` option of `definePermDock`: the version, instance and subject
 * caches of one app, built together so they agree on one staleness window.
 */
export type AppCacheOptions = {
  /**
   * A store shared by every process, such as Redis or a runtime cache, for the
   * authorization versions (`memoryVersionCache({ shared })`). Without one the
   * versions are per process.
   */
  readonly store?: VersionStore;
  /**
   * Receives each write and delete to `store`, which no read awaits. On a
   * serverless host pass the platform's `waitUntil`: otherwise the instance can
   * freeze after the response and the write never lands.
   */
  readonly waitUntil?: (promise: Promise<unknown>) => void;
  /**
   * How stale a read may be, in milliseconds: the lifetime of a version, the
   * longest an instance is reused and the longest a subject record answers a
   * read with no known version. Default 30,000; clamped to 0 to 60,000.
   */
  readonly maxStaleMs?: number;
};

/** The three caches one app definition holds. */
export type AppCaches = {
  readonly versions: VersionCache;
  readonly instances: InstanceCache;
  readonly subjects: SubjectCache;
};

const DEFAULT_MAX_STALE_MS = 30_000;

/**
 * The caches `cache` describes. A cache in `given` is kept as it is, and the
 * subject cache compares with whichever version cache the app ends up with.
 */
export function appCaches(
  cache: AppCacheOptions,
  given: Partial<AppCaches> = {},
): AppCaches {
  const maxStaleMs = cache.maxStaleMs ?? DEFAULT_MAX_STALE_MS;
  const versions =
    given.versions ??
    memoryVersionCache(
      compact({ maxStaleMs, shared: cache.store, waitUntil: cache.waitUntil }),
    );
  return {
    versions,
    instances: given.instances ?? instanceCache({ maxAgeMs: maxStaleMs }),
    subjects: given.subjects ?? memorySubjectCache({ maxStaleMs, versions }),
  };
}
