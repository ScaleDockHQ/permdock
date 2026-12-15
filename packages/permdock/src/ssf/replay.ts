import type { ReplayStore } from "./types.ts";

import { epochSeconds } from "../core/time.ts";

export function memoryReplayStore(): ReplayStore {
  const seen = new Map<string, number | undefined>();

  function evict(now = epochSeconds()): void {
    for (const [jti, expiresAt] of seen) {
      if (expiresAt !== undefined && expiresAt <= now) {
        seen.delete(jti);
      }
    }
  }

  return {
    seen(jti: string): boolean {
      evict();
      return seen.has(jti);
    },
    remember(jti: string, expiresAt?: number): void {
      evict();
      seen.set(jti, expiresAt);
    },
    claim(key: string, expiresAt?: number): boolean {
      evict();
      if (seen.has(key)) {
        return false;
      }
      seen.set(key, expiresAt);
      return true;
    },
    release(key: string): void {
      seen.delete(key);
    },
  };
}

/**
 * Records `key` and tells whether this is its first use, through the store's
 * atomic `claim` when it has one.
 */
export async function claimOnce(
  replay: ReplayStore,
  key: string,
  expiresAt: number,
): Promise<boolean> {
  if (replay.claim !== undefined) {
    return replay.claim(key, expiresAt);
  }
  if (await replay.seen(key)) {
    return false;
  }
  await replay.remember(key, expiresAt);
  return true;
}
