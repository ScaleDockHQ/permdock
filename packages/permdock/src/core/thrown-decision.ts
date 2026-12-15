import type { Decision } from "./decision.ts";

import { unreadableDecision } from "./unreadable-decision.ts";
import { PermDockValidationError } from "./validation-error.ts";

/**
 * The decision for a server check whose evaluation threw. An input that cannot
 * be read denies. A configuration mistake (an async or missing schema) still
 * throws, as the errors page says.
 */
export function thrownDecision(error: unknown, explain: boolean): Decision {
  if (
    error instanceof PermDockValidationError &&
    error.code !== "invalid-data"
  ) {
    throw error;
  }
  return unreadableDecision(explain);
}
