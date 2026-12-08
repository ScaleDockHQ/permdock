import type { PrincipalDisplay, PrincipalSource } from "./principal-source.ts";

import { ownRecord } from "./paths.ts";

const DISPLAY_NAME_LENGTH = 120;
const DISPLAY_BATCH = 100;

/**
 * A display name as a reader shows it: one line, control and format characters
 * dropped, at most 120 UTF-16 code units. `undefined` for anything that leaves
 * no text.
 */
function displayName(value: unknown): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const name = value
    .replaceAll(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, " ")
    .replaceAll(/\s+/gu, " ")
    .trim()
    .slice(0, DISPLAY_NAME_LENGTH)
    .replace(/[\uD800-\uDBFF]$/u, "")
    .trim();
  return name === "" ? undefined : name;
}

async function displayBatch(
  display: NonNullable<PrincipalSource["display"]>,
  batch: readonly string[],
): Promise<readonly (readonly [string, PrincipalDisplay])[]> {
  let answer: unknown;
  try {
    answer = await display(batch);
  } catch {
    return [];
  }
  if (!(answer instanceof Map)) {
    return [];
  }
  const found: (readonly [string, PrincipalDisplay])[] = [];
  for (const id of batch) {
    const name = displayName(ownRecord(answer.get(id))?.["name"]);
    if (name !== undefined) {
      found.push([id, Object.freeze({ name })]);
    }
  }
  return found;
}

/**
 * `source.display(ids)` for the distinct non-empty `ids`, asked 100 at a time.
 * It never throws and never changes a decision: no source or method, a throw, a
 * rejection or an answer that is not a `Map` leaves those ids out, and so does
 * an entry for an id that was not asked or with no usable name.
 */
export async function principalDisplay(
  source: Pick<PrincipalSource, "display"> | undefined,
  ids: readonly string[],
): Promise<ReadonlyMap<string, PrincipalDisplay>> {
  const asked = [
    ...new Set(ids.filter((id) => typeof id === "string" && id.trim() !== "")),
  ];
  if (source?.display === undefined || asked.length === 0) {
    return new Map();
  }
  const display = source.display.bind(source);
  const batches: (readonly string[])[] = [];
  for (let start = 0; start < asked.length; start += DISPLAY_BATCH) {
    batches.push(asked.slice(start, start + DISPLAY_BATCH));
  }
  const found = await Promise.all(
    batches.map((batch) => displayBatch(display, batch)),
  );
  return new Map(found.flat());
}
