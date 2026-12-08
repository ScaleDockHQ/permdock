import type { MembershipSource } from "./interfaces.ts";

import { rfc3339 } from "./time.ts";

const LAST_USED_BATCH = 100;

async function lastUsedBatch(
  read: NonNullable<MembershipSource["lastUsed"]>,
  tenant: string,
  principals: readonly string[],
): Promise<[string, string][]> {
  let answered: unknown;
  try {
    answered = await read({ tenant, principals });
  } catch {
    return [];
  }
  if (!(answered instanceof Map)) {
    return [];
  }
  const found: [string, string][] = [];
  for (const id of principals) {
    const seconds: unknown = answered.get(id);
    if (typeof seconds !== "number" || !(seconds >= 0)) {
      continue;
    }
    try {
      found.push([id, rfc3339(seconds)]);
    } catch {
      // A reading outside the `Date` range is no reading.
    }
  }
  return found;
}

/**
 * `source.lastUsed` for the distinct non-empty `principals` in `tenant`, asked
 * 100 at a time and answered as RFC 3339 strings. It never throws and no
 * decision reads it: no source or method, a throw, a rejection or an answer
 * that is not a `Map` leaves those principals out, and so does an entry for a
 * principal that was not asked or a reading that is not Unix seconds.
 */
export async function lastUsedAt(
  source: Pick<MembershipSource, "lastUsed"> | undefined,
  tenant: string,
  principals: readonly string[],
): Promise<ReadonlyMap<string, string>> {
  const asked = [
    ...new Set(principals.filter((id) => typeof id === "string" && id !== "")),
  ];
  if (source?.lastUsed === undefined || asked.length === 0) {
    return new Map();
  }
  const read = source.lastUsed.bind(source);
  const batches: (readonly string[])[] = [];
  for (let start = 0; start < asked.length; start += LAST_USED_BATCH) {
    batches.push(asked.slice(start, start + LAST_USED_BATCH));
  }
  const found = await Promise.all(
    batches.map((batch) => lastUsedBatch(read, tenant, batch)),
  );
  return new Map(found.flat());
}
