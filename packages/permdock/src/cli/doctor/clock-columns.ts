import type { DoctorFinding } from "../shared/doctor-types.ts";

import { isRecord } from "../../core/compact.ts";
import {
  clockFromNode,
  columnName,
  operatorName,
} from "../rls/import-nodes.ts";

const COMPARISONS: ReadonlySet<string> = new Set([
  "=",
  "<",
  "<=",
  ">",
  ">=",
  "<>",
]);

/**
 * The columns a policy clause compares with the clock (`col > now() + interval
 * '1 day'`), in order and without repeats: the comparisons `clock.after`,
 * `clock.before` and `clock.now` compile to.
 */
function clockColumns(expr: unknown): readonly string[] {
  const out = new Set<string>();
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) {
      for (const item of value) {
        visit(item);
      }
      return;
    }
    if (!isRecord(value)) {
      return;
    }
    const expression = value["A_Expr"];
    if (isRecord(expression) && COMPARISONS.has(operatorName(value) ?? "")) {
      const left = columnName(expression["lexpr"]);
      const right = columnName(expression["rexpr"]);
      const column = left ?? right;
      const other =
        left === undefined ? expression["lexpr"] : expression["rexpr"];
      if (column !== undefined && clockFromNode(other) !== undefined) {
        out.add(column);
      }
    }
    for (const child of Object.values(value)) {
      visit(child);
    }
  };
  visit(expr);
  return [...out];
}

/** What `clockFindings` reads of a policy found in the project's SQL. */
type ClockPolicy = {
  readonly using?: unknown;
  readonly check?: unknown;
  readonly key: string;
  readonly file: string;
  readonly line: number;
  readonly name: string;
  readonly superseded?: boolean;
};

/**
 * PD160: a policy that compares a column with the clock (`col > now() +
 * interval '1 day'`) reads every row unless an index leads with that column.
 */
export function clockFindings(
  policy: ClockPolicy,
  leads: ReadonlyMap<string, ReadonlySet<string>>,
  lockNote: (table: string, column: string) => string,
): DoctorFinding[] {
  if (policy.superseded === true) {
    return [];
  }
  return [
    ...new Set([...clockColumns(policy.using), ...clockColumns(policy.check)]),
  ]
    .filter(
      (column) => leads.get(policy.key)?.has(column.toLowerCase()) !== true,
    )
    .map((column) => ({
      code: "PD160",
      severity: "warning" as const,
      target: `${policy.key}.${column}`,
      message: `${policy.file}:${String(policy.line)} policy ${policy.name} on ${policy.key} compares ${column} with the clock, and no index leads with ${column}, so on a large table Postgres filters every row`,
      fix: `create index on ${policy.key} (${column}). ${lockNote(policy.key, column)}`,
    }));
}

/** One finding per target: several policies on a table repeat the same index. */
export function uniqueTargets(
  findings: readonly DoctorFinding[],
): DoctorFinding[] {
  return findings.filter(
    (finding, at) =>
      findings.findIndex((item) => item.target === finding.target) === at,
  );
}
