import type { PolicySource } from "../doctor/policy-rules.ts";
import type { SqlConnect } from "../pg.ts";

import { isRecord } from "../../core/compact.ts";
import { parseSqlLenient, readPolicy } from "../sql/ast.ts";
import { quoteIdent } from "../sql/quote.ts";
import { droppedPolicy } from "./report.ts";

/** One `create policy` the files leave in place, as written. */
export type DryRunPolicy = {
  readonly name: string;
  /** `schema.table`. */
  readonly table: string;
  readonly file: string;
  readonly line: number;
  readonly sql: string;
  /** The quoted `"schema"."table"` the `drop policy` names. */
  readonly target: string;
};

/** A policy Postgres refused, with its SQLSTATE when the driver gave one. */
export type DryRunFailure = Omit<DryRunPolicy, "sql" | "target"> & {
  readonly code?: string;
  readonly error: string;
};

export type DryRunReport = {
  readonly policies: number;
  readonly failures: readonly DryRunFailure[];
};

/**
 * Waits this long for a table lock before the policy counts as refused, so the
 * check never queues behind live traffic for long.
 */
const LOCK_TIMEOUT = "2s";

function key(schema: string, table: string, name: string): string {
  return `${schema}.${table}.${name}`.toLowerCase();
}

/**
 * The `create policy` statements the files leave in place: in file order, a
 * later one replaces one of the same name on the same table, and `drop policy`
 * removes it, as `rls report` reads them.
 */
export async function livePolicies(
  sources: readonly PolicySource[],
): Promise<readonly DryRunPolicy[]> {
  const byKey = new Map<string, DryRunPolicy>();
  for (const source of sources) {
    for (const node of await parseSqlLenient(source.text)) {
      if (node.kind === "DropStmt") {
        const dropped = droppedPolicy(node.node);
        if (dropped !== undefined) {
          byKey.delete(key(dropped.schema, dropped.table, dropped.name));
        }
        continue;
      }
      const policy = readPolicy(node);
      if (policy === undefined) {
        continue;
      }
      const id = key(policy.schema, policy.table, policy.name);
      byKey.delete(id);
      byKey.set(id, {
        name: policy.name,
        table: `${policy.schema}.${policy.table}`,
        file: source.file,
        line: node.line,
        sql: node.text,
        target: `${quoteIdent(policy.schema)}.${quoteIdent(policy.table)}`,
      });
    }
  }
  return [...byKey.values()];
}

function failureOf(policy: DryRunPolicy, error: unknown): DryRunFailure {
  const { sql: _sql, target: _target, ...where } = policy;
  const code =
    isRecord(error) && typeof error["code"] === "string"
      ? error["code"]
      : undefined;
  return {
    ...where,
    ...(code === undefined ? {} : { code }),
    error: error instanceof Error ? error.message : String(error),
  };
}

/**
 * Creates each policy against `db` and rolls it back: one transaction per
 * policy, so the table lock `create policy` takes is held only for that
 * statement, and an existing policy of the same name is dropped first inside
 * the transaction. Nothing is committed.
 */
export async function dryRunPolicies(
  db: string,
  connect: SqlConnect,
  policies: readonly DryRunPolicy[],
): Promise<DryRunReport> {
  const client = await connect(db);
  const failures: DryRunFailure[] = [];
  try {
    for (const policy of policies) {
      await client.query("begin", []);
      try {
        await client.query(`set local lock_timeout = '${LOCK_TIMEOUT}'`, []);
        await client.query(
          `drop policy if exists ${quoteIdent(policy.name)} on ${policy.target}`,
          [],
        );
        await client.query(policy.sql, []);
      } catch (error) {
        failures.push(failureOf(policy, error));
      } finally {
        await client.query("rollback", []);
      }
    }
  } finally {
    await client.end();
  }
  return { policies: policies.length, failures };
}
