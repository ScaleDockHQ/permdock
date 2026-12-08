import type { AccessMatrix, BuiltRls } from "./build";
import type { Definition, Diagnostic } from "./definition";

import { buildHandWritten, buildPolicy, personaAccess } from "./build";
import { readDefinition } from "./definition";

export type Evaluation =
  | {
      readonly ok: true;
      readonly definition: Definition;
      /** Every permission key the definition declares. */
      readonly keys: readonly string[];
      /** Set when the definition has hand-written policies. */
      readonly handWritten: BuiltRls | undefined;
      readonly access: AccessMatrix;
      readonly diagnostics: readonly Diagnostic[];
    }
  | { readonly ok: false; readonly diagnostics: readonly Diagnostic[] };

/**
 * Everything the playground computes in the browser: the definition read as
 * data, the policy built with PermDock's builders, the hand-written policies
 * from `permdock/rls`, and each persona's in-process answer. Nothing in the
 * text is run as code.
 */
export function evaluateDefinition(text: string): Evaluation {
  const read = readDefinition(text);
  if (!read.ok) {
    return read;
  }
  const { definition, locate } = read;
  const built = buildPolicy(definition, locate);
  if (!built.ok) {
    return built;
  }
  const handWritten =
    definition.policies === undefined
      ? undefined
      : buildHandWritten(definition, built.policy, locate);
  const access = personaAccess(definition, built.policy, locate);
  return {
    ok: true,
    definition,
    keys: built.keys,
    handWritten,
    access,
    diagnostics: [...(handWritten?.diagnostics ?? []), ...access.diagnostics],
  };
}
