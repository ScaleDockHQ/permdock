import type { Decision } from "./decision.ts";
import type { EvalEnv } from "./events.ts";
import type { DecideOptions } from "./permdock.ts";
import type { Permission } from "./permission-types.ts";
import type { Policy } from "./policy-types.ts";
import type { Subject } from "./subject.ts";

import { finish } from "./events.ts";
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

/** One text field of a value that may not be a permission, or `undefined`. */
function textOf(value: unknown, key: string): string | undefined {
  if (value === null || typeof value !== "object") {
    return undefined;
  }
  try {
    const read: unknown = Reflect.get(value, key);
    return typeof read === "string" ? read : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Emits the decision event of a check whose evaluation threw before it emitted,
 * as `complete` emits every other decision: once, to the listeners and the
 * sink, with the fields of the permission it can read. Nothing here throws.
 */
export function finishThrown(
  policy: Policy,
  subject: Subject,
  permission: unknown,
  data: unknown,
  decision: Decision,
  options: DecideOptions,
  env: EvalEnv,
  durationMs?: number,
): void {
  // SAFETY: finish reads only key, scope and resource, each text or absent here.
  const readable = {
    key: textOf(permission, "key"),
    scope: textOf(permission, "scope"),
    resource: textOf(permission, "resource"),
  } as unknown as Permission;
  try {
    finish(
      policy,
      subject,
      readable,
      data,
      decision,
      options,
      env,
      options.trusted === true,
      undefined,
      undefined,
      durationMs,
    );
  } catch {
    // An event that cannot be built is dropped; the denial stands.
  }
}
