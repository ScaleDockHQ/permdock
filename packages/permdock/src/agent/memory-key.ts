import type { Delegation, Subject } from "../core/subject.ts";

import { canonicalJson } from "../core/canonical-json.ts";
import { sha256Digest } from "../core/sha256.ts";

const PREFIX = "amk1:";

/** A list as a set: each entry in canonical JSON, sorted, without repeats. */
function setOf(list: unknown): readonly string[] | null {
  if (list === undefined) {
    return null;
  }
  const entries = Array.isArray(list) ? list : [list];
  return [...new Set(entries.map((entry) => canonicalJson(entry)))].toSorted();
}

/**
 * What a delegation covers, without its `chain`: two delegations that cover the
 * same permissions through the same entries digest alike, in any order.
 */
function delegationDigest(delegation: Delegation | undefined): string | null {
  if (delegation === undefined) {
    return null;
  }
  return sha256Digest(
    canonicalJson([
      setOf(delegation.scopes),
      setOf(delegation.authorizationDetails),
      setOf(delegation.access),
    ]),
  );
}

/**
 * The partition an agent's memory belongs to: one stable key over the
 * principal, the active tenant, the actor and what the delegation covers. Two
 * runs get the same key only when all four are equal, so what an agent stored
 * for one user, tenant, agent or delegation is never read under another. `null`
 * for a subject without a principal: an anonymous run has no memory to key.
 *
 * Pass the subject of the instance the run decides with (`(await
 * agent.getPermDock(context)).subject`), never values a model named.
 */
export function agentMemoryKey(
  subject: Pick<Subject, "principal" | "actor" | "delegation">,
): string | null {
  const principal = subject.principal;
  if (
    principal === null ||
    typeof principal.id !== "string" ||
    principal.id === ""
  ) {
    return null;
  }
  const actor = subject.actor;
  return `${PREFIX}${sha256Digest(
    canonicalJson([
      principal.id,
      principal.tenant ?? null,
      actor === undefined ? null : [actor.kind, actor.id],
      delegationDigest(subject.delegation),
    ]),
  )}`;
}
