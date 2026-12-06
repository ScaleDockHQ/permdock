import type { ActionResult } from "./action-result.ts";

/** What `SubmissionStore.claim` found for a key. */
export type SubmissionClaim =
  | { readonly status: "new" }
  | { readonly status: "running" }
  | { readonly status: "done"; readonly result: ActionResult<unknown> };

/**
 * Remembers the submissions a protected action ran, so a replayed submission
 * does not run twice. The key a caller passes already names the principal, the
 * permission and the submission. A claim lasts until `settle` or `release`; a
 * store expires its entries on its own.
 */
export type SubmissionStore = {
  /** Names the implementation in errors. */
  readonly name?: string;
  /**
   * Claims `key` when nothing holds it and answers `new`. Answers `running`
   * while another call holds the claim and `done` with the stored result once
   * it settled. Must be atomic: two calls for one key never both get `new`.
   */
  readonly claim: (key: string) => Promise<SubmissionClaim>;
  /** Stores the result of the call that claimed `key`. */
  readonly settle: (
    key: string,
    result: ActionResult<unknown>,
  ) => Promise<void>;
  /** Drops the claim on `key`, so the next submission runs. */
  readonly release: (key: string) => Promise<void>;
};

export type MemorySubmissionStoreOptions = {
  /** How long a claim or a result is kept; default 10 minutes. */
  readonly ttlMs?: number;
  /** Most entries kept; the oldest go first. Default 10,000. */
  readonly max?: number;
  /** The clock, for tests. */
  readonly now?: () => number;
};

type Entry = { readonly until: number; readonly claim: SubmissionClaim };

const DEFAULT_TTL_MS = 10 * 60 * 1000;
const DEFAULT_MAX = 10_000;

/**
 * A `SubmissionStore` in this process. It holds for one server only: behind a
 * load balancer, a replay that reaches another instance runs again, so use a
 * shared store there.
 */
export function memorySubmissionStore(
  options: MemorySubmissionStoreOptions = {},
): SubmissionStore {
  const ttl = options.ttlMs ?? DEFAULT_TTL_MS;
  const max = options.max ?? DEFAULT_MAX;
  const now = options.now ?? Date.now;
  const entries = new Map<string, Entry>();
  const live = (key: string): Entry | undefined => {
    const entry = entries.get(key);
    if (entry !== undefined && entry.until <= now()) {
      entries.delete(key);
      return undefined;
    }
    return entry;
  };
  const put = (key: string, claim: SubmissionClaim): void => {
    entries.delete(key);
    entries.set(key, { until: now() + ttl, claim });
    while (entries.size > max) {
      const [oldest] = entries.keys();
      if (oldest === undefined) {
        break;
      }
      entries.delete(oldest);
    }
  };
  return Object.freeze({
    name: "memory",
    claim(key: string): Promise<SubmissionClaim> {
      const entry = live(key);
      if (entry !== undefined) {
        return Promise.resolve(entry.claim);
      }
      put(key, { status: "running" });
      return Promise.resolve({ status: "new" });
    },
    settle(key: string, result: ActionResult<unknown>): Promise<void> {
      put(key, { status: "done", result });
      return Promise.resolve();
    },
    release(key: string): Promise<void> {
      entries.delete(key);
      return Promise.resolve();
    },
  });
}
