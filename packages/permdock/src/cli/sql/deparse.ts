import { deparse, parse } from "pgsql-parser";

import { isRecord } from "../../core/compact.ts";
import { configError } from "../core/errors.ts";

/** The byte offsets a parse records, which differ between two parses. */
const OFFSETS: ReadonlySet<string> = new Set([
  "location",
  "list_start",
  "list_end",
]);

/** `node` without its byte offsets. */
function located(node: unknown): unknown {
  if (Array.isArray(node)) {
    return node.map(located);
  }
  if (!isRecord(node)) {
    return node;
  }
  return Object.fromEntries(
    Object.entries(node)
      .filter(([key]) => !OFFSETS.has(key))
      .map(([key, value]) => [key, located(value)]),
  );
}

async function reparsed(text: string): Promise<unknown> {
  const result = await parse(`select ${text}`);
  const statement: unknown = result.stmts?.[0]?.stmt;
  const select: unknown = isRecord(statement)
    ? statement["SelectStmt"]
    : undefined;
  const targets: unknown = isRecord(select) ? select["targetList"] : undefined;
  const first: unknown = Array.isArray(targets) ? targets[0] : undefined;
  const target: unknown = isRecord(first) ? first["ResTarget"] : undefined;
  return isRecord(target) ? target["val"] : undefined;
}

/**
 * The SQL text of an expression node from pgsql-parser's own parse tree,
 * checked by parsing it back: text that parses to another expression, or not at
 * all, would import a different policy than the one the file holds.
 *
 * @throws {CliError} When the text does not parse back to `expr`.
 */
export async function deparseExpression(
  expr: unknown,
  where: string,
): Promise<string> {
  // SAFETY: callers pass a node from pgsql-parser's own parse tree, which deparse accepts.
  const text = await deparse(expr as Parameters<typeof deparse>[0]);
  let back: unknown;
  try {
    back = await reparsed(text);
  } catch {
    back = undefined;
  }
  if (JSON.stringify(located(back)) !== JSON.stringify(located(expr))) {
    throw configError(
      `PermDock CLI: rls import: ${where}: pgsql-parser writes the expression back as ${text}, which does not parse to the same expression, so the import would change the policy; rewrite the expression in a simpler form`,
    );
  }
  return text;
}
