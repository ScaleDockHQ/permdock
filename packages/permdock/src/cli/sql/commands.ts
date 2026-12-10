import type { SqlCommand } from "../../core/sql.ts";
import type { RlsActions } from "../types.ts";

import { defaultSqlCommand } from "../../core/sql.ts";

/** The action that shows a row's key and label only, never the row. */
export const LOOKUP_ACTION = "lookup";

/**
 * The first word of a camelCase, snake_case or kebab-case compound that infers
 * a command: `updateStatus`, `list_archived`, `markPaid`, `pause_run`. `mark`,
 * `pause` and `resume` infer only with a suffix. Any other verb needs an
 * `rls.actions` entry.
 */
const VERB_PREFIX =
  /^(read|list|get|create|duplicate|update|delete|remove|approve|reject|cancel|send|withdraw|confirm|fulfill|receive|reimburse|writeOff|mark|pause|resume)(?=[A-Z0-9_-])/u;

/**
 * The SQL command a compound action name implies through its default-verb
 * prefix, or `undefined` for an exact verb, a configured action or any other
 * name.
 */
export function inferredCommand(
  action: string,
  actions?: RlsActions,
): SqlCommand | undefined {
  if (
    (actions !== undefined && Object.hasOwn(actions, action)) ||
    defaultSqlCommand(action) !== undefined
  ) {
    return undefined;
  }
  const verb = VERB_PREFIX.exec(action)?.[1];
  return verb === undefined ? undefined : prefixCommand(verb);
}

function prefixCommand(verb: string): SqlCommand | undefined {
  switch (verb) {
    case "mark":
    case "pause":
    case "resume":
      return "update";
    default:
      return defaultSqlCommand(verb);
  }
}

/**
 * The SQL command `action` compiles to: `rls.actions` first, then a default
 * verb, then a compound whose prefix is one ({@link inferredCommand}). Any
 * other verb is `undefined`, as `'none'` is: no policy, and its grants are
 * still seeded.
 */
export function commandFor(
  action: string,
  actions?: RlsActions,
): SqlCommand | undefined {
  if (actions !== undefined && Object.hasOwn(actions, action)) {
    const configured = actions[action];
    return configured === "none" ? undefined : configured;
  }
  return defaultSqlCommand(action) ?? inferredCommand(action, actions);
}
