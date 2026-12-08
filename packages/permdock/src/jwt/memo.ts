import type {
  TokenVerifier,
  VerificationFailure,
  VerifiedToken,
} from "../core/interfaces.ts";
import type { TokenMemoOptions } from "./types.ts";

import { freezeDeep } from "../core/freeze.ts";
import { nowMillis } from "../core/time.ts";

type Verified = VerifiedToken | VerificationFailure;

type Entry = { promise: Promise<Verified>; until: number };

export type TokenMemo = {
  readonly verify: (
    token: string,
    expectations: Parameters<TokenVerifier["verify"]>[1],
    verify: () => Promise<Verified>,
  ) => Promise<Verified>;
  readonly clear: () => void;
};

const DEFAULT_MAX_ENTRIES = 1000;
const DEFAULT_MAX_AGE_MS = 60_000;

function atLeast(
  value: number | undefined,
  least: number,
  byDefault: number,
): number {
  return value === undefined || !Number.isFinite(value)
    ? byDefault
    : Math.max(least, Math.floor(value));
}

/**
 * The memo key of one call. A call with no expectation is keyed by the token
 * itself; a compact JWT never starts with `[`, so the two forms cannot
 * collide.
 */
function keyOf(
  token: string,
  expectations: Parameters<TokenVerifier["verify"]>[1],
): string {
  const { issuer, audience, typ, clockTolerance } = expectations;
  return issuer === undefined &&
    audience === undefined &&
    typ === undefined &&
    clockTolerance === undefined
    ? token
    : JSON.stringify([token, issuer, audience, typ, clockTolerance]);
}

/**
 * Verified tokens by token and expectations, least recently used first out.
 * Only a success is kept, never past the token's `exp` and never without one.
 * The state belongs to the verifier that created it.
 */
export function tokenMemo(options: TokenMemoOptions): TokenMemo {
  const maxEntries = atLeast(options.maxEntries, 1, DEFAULT_MAX_ENTRIES);
  const maxAgeMs = atLeast(options.maxAgeMs, 0, DEFAULT_MAX_AGE_MS);
  const entries = new Map<string, Entry>();

  const drop = (key: string, entry: Entry): void => {
    if (entries.get(key) === entry) {
      entries.delete(key);
    }
  };

  return {
    verify(token, expectations, verify): Promise<Verified> {
      const key = keyOf(token, expectations);
      const now = nowMillis();
      const hit = entries.get(key);
      if (hit !== undefined) {
        entries.delete(key);
        if (hit.until > now) {
          entries.set(key, hit);
          return hit.promise;
        }
      }
      const entry: Entry = { promise: verify(), until: now + maxAgeMs };
      entry.promise = entry.promise.then(
        (result) => {
          const exp = result.ok ? result.claims.exp : undefined;
          if (typeof exp !== "number") {
            drop(key, entry);
            return result;
          }
          entry.until = Math.min(entry.until, exp * 1000);
          if (entry.until <= nowMillis()) {
            drop(key, entry);
          }
          return freezeDeep(result);
        },
        (error: unknown) => {
          drop(key, entry);
          throw error;
        },
      );
      entries.set(key, entry);
      if (entries.size > maxEntries) {
        const [oldest] = entries.keys();
        if (oldest !== undefined) {
          entries.delete(oldest);
        }
      }
      return entry.promise;
    },
    clear(): void {
      entries.clear();
    },
  };
}
