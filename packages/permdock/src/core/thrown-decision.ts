import type { Decision } from "./decision.ts";

import { LOAD_FAILED } from "./decision.ts";
import { PermDockValidationError } from "./validation-error.ts";

/**
 * The decision for a check whose evaluation threw: a row that cannot be read,
 * such as a proxy or getter that throws, or a value that is not a permission.
 * It fails closed. A configuration mistake (an async or missing schema) still
 * throws, as the errors page says.
 */
export function thrownDecision(error: unknown, explain: boolean): Decision {
  if (
    error instanceof PermDockValidationError &&
    error.code !== "invalid-data"
  ) {
    throw error;
  }
  return explain
    ? {
        ...LOAD_FAILED,
        trace: { evaluated: 0, allows: [], denies: [], skipped: [] },
      }
    : LOAD_FAILED;
}
