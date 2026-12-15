import type { Decision } from "./decision.ts";

import { LOAD_FAILED } from "./decision.ts";

/**
 * The decision for a check whose evaluation threw because it could not read its
 * input: a row or `args` whose proxy or getter throws, or a value that is not a
 * permission. It fails closed.
 */
export function unreadableDecision(explain: boolean): Decision {
  return explain
    ? {
        ...LOAD_FAILED,
        trace: { evaluated: 0, allows: [], denies: [], skipped: [] },
      }
    : LOAD_FAILED;
}
