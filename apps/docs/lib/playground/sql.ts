import type { generateRlsSql } from "permdock/cli";

import type { Diagnostic } from "./definition";

import { buildPolicy } from "./build";
import { readDefinition } from "./definition";
import { DEFINITION_LIMITS } from "./json";

export type PlaygroundGrantKey = {
  readonly role: string;
  readonly permission: string;
  readonly grantKey: string;
  readonly scope: string;
  readonly effect: "allow" | "deny";
};

export type PlaygroundSql =
  | {
      readonly ok: true;
      readonly helpersOnly: boolean;
      readonly policies: string;
      readonly helpers: string;
      readonly seeds: string;
      readonly grantKeys: readonly PlaygroundGrantKey[];
      readonly warnings: readonly string[];
    }
  | { readonly ok: false; readonly diagnostics: readonly Diagnostic[] };

/** The largest request body the SQL route reads, in bytes. */
export const SQL_BODY_LIMIT = DEFINITION_LIMITS.maxLength * 4;

let generator: Promise<typeof generateRlsSql> | undefined;

/**
 * `permdock/cli` from the installed package. Turbopack does not bundle it: the
 * CLI entry's module graph reaches the whole command runner, including a worker
 * file and a native keyring module that a route bundle cannot hold, so Node
 * loads the package at run time and output tracing copies it.
 */
function loadGenerator(): Promise<typeof generateRlsSql> {
  generator ??= import(
    /* turbopackIgnore: true */
    "permdock/cli"
  ).then((cli) => cli.generateRlsSql);
  return generator;
}

/**
 * The SQL `permdock generate --only rls` writes for the definition, from the
 * same in-memory generator the CLI runs. The definition is read as data and
 * built with PermDock's builders; the generator reads no file, database or
 * network. With hand-written policies it writes only the helpers and seeds, as
 * `--helpers-only` does.
 */
export async function playgroundSql(text: string): Promise<PlaygroundSql> {
  const read = readDefinition(text);
  if (!read.ok) {
    return read;
  }
  const { definition, locate } = read;
  const built = buildPolicy(definition, locate);
  if (!built.ok) {
    return built;
  }
  const tables: Record<string, string | false> = {};
  for (const [name, spec] of Object.entries(definition.resources)) {
    tables[name] = spec.table ?? false;
  }
  const helpersOnly = definition.policies !== undefined;
  const generate = await loadGenerator();
  const generated = generate(built.policy, { rls: { tables }, helpersOnly });
  if (!generated.ok) {
    return {
      ok: false,
      diagnostics: [locate([], "permdock", generated.refusal)],
    };
  }
  return {
    ok: true,
    helpersOnly,
    policies: generated.policies,
    helpers: generated.helpers,
    seeds: generated.seeds,
    grantKeys: generated.grantKeys.map((row) => ({
      role: row.role,
      permission: row.permission,
      grantKey: row.grantKey,
      scope: row.scope,
      effect: row.effect,
    })),
    warnings: generated.warnings,
  };
}
