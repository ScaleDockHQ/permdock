import type {
  PermDock,
  Permission,
  Policy,
  RelationSource,
  Subject,
} from "../index.ts";

import { getPermDock } from "../index.ts";

export type PeriodIsolationHolder<TRow> = {
  readonly label?: string;
  readonly subject: Subject;
  /**
   * Rows dated inside this holder's period; must be granted to this holder and
   * denied to the other.
   */
  readonly rows: readonly TRow[];
};

export type PeriodIsolationOptions<TRow> = {
  readonly policy: Policy;
  readonly permission: Permission;
  readonly relations: RelationSource;
  readonly first: PeriodIsolationHolder<TRow>;
  readonly second: PeriodIsolationHolder<TRow>;
  /** Optional rows dated outside both periods; must be denied to both holders. */
  readonly outside?: readonly TRow[];
  /** Optional decision clock (Unix seconds). */
  readonly now?: () => number;
};

export type PeriodIsolationResult = {
  readonly checked: number;
  readonly passed: true;
};

async function assertAccess<TRow>(
  permdock: PermDock,
  permission: Permission<string, TRow>,
  rows: readonly TRow[],
  expected: boolean,
  description: string,
): Promise<number> {
  await permdock.prefetchRelations(permission, rows);
  for (const [index, row] of rows.entries()) {
    // SAFETY: TRow is the resource row type matching permission.
    const decision = permdock.decide(permission, row as never);
    const actual = decision.outcome === "granted";
    if (actual !== expected) {
      const detail =
        decision.outcome === "denied"
          ? `denied (${decision.denials[0]?.reason ?? "unknown"})`
          : decision.outcome;
      throw new Error(
        `testPeriodIsolation: expected ${expected ? "granted" : "denied"} for ${description} (row ${String(index)}), got ${detail}`,
      );
    }
  }
  return rows.length;
}

/**
 * Proves period isolation between two holders of the same asset or resource:
 * the first holder can read its own period's rows and cannot read the second
 * holder's rows, the second holder can read its own period's rows and cannot
 * read the first holder's rows, and any `outside` rows are denied to both.
 */
export async function testPeriodIsolation<TRow>(
  options: PeriodIsolationOptions<TRow>,
): Promise<PeriodIsolationResult> {
  const {
    policy,
    permission,
    relations,
    first,
    second,
    outside = [],
    now,
  } = options;
  const firstLabel = first.label ?? "first holder";
  const secondLabel = second.label ?? "second holder";
  const shared = { relations, ...(now === undefined ? {} : { now }) };
  const firstDock = await getPermDock(policy, first.subject, shared);
  const secondDock = await getPermDock(policy, second.subject, shared);

  let checked = 0;
  checked += await assertAccess(
    firstDock,
    permission,
    first.rows,
    true,
    `${firstLabel} reading own period`,
  );
  checked += await assertAccess(
    secondDock,
    permission,
    first.rows,
    false,
    `${secondLabel} reading ${firstLabel}'s period`,
  );
  checked += await assertAccess(
    secondDock,
    permission,
    second.rows,
    true,
    `${secondLabel} reading own period`,
  );
  checked += await assertAccess(
    firstDock,
    permission,
    second.rows,
    false,
    `${firstLabel} reading ${secondLabel}'s period`,
  );
  if (outside.length > 0) {
    checked += await assertAccess(
      firstDock,
      permission,
      outside,
      false,
      `${firstLabel} reading outside period`,
    );
    checked += await assertAccess(
      secondDock,
      permission,
      outside,
      false,
      `${secondLabel} reading outside period`,
    );
  }
  return { checked, passed: true };
}
