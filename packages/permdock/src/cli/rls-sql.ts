import type { Policy } from "../index.ts";
import type { RolePermission } from "./rls/helpers.ts";
import type { PermDockConfig, RlsDialect } from "./types.ts";

import { describeError } from "./core/errors.ts";
import { buildContext } from "./rls/generate-context.ts";
import { generateOptions, isRefusal } from "./rls/generate-options.ts";
import { generateSql } from "./rls/generate-sql.ts";

export type GenerateRlsSqlOptions = {
  /**
   * The `rls` section of `permdock.config.ts`; `dialect` defaults to
   * `rls.dialect`, then `supabase`.
   */
  readonly rls?: PermDockConfig["rls"];
  readonly dialect?: RlsDialect;
  /** Only the helpers and their seeds, as `--helpers-only` writes them. */
  readonly helpersOnly?: boolean;
};

/** One row of `role_permissions`: the grant key a role holds on a scope. */
export type GeneratedGrantKey = RolePermission;

export type GeneratedRlsSql =
  | {
      readonly ok: true;
      /** The whole script, as `permdock generate --only rls` prints it. */
      readonly text: string;
      /** The table policies, empty with `helpersOnly`. */
      readonly policies: string;
      /** The helper schema, functions and grants. */
      readonly helpers: string;
      /** The `role_permissions` rows. */
      readonly seeds: string;
      readonly grantKeys: readonly GeneratedGrantKey[];
      readonly warnings: readonly string[];
    }
  | { readonly ok: false; readonly refusal: string };

/**
 * The SQL `permdock generate --only rls --target sql` writes for `policy`,
 * built in memory: it reads no file, no database and no network, so a server
 * can run it on a policy it rebuilt from data. A refusal is the message the CLI
 * exits 2 with.
 */
export function generateRlsSql(
  policy: Policy,
  options: GenerateRlsSqlOptions = {},
): GeneratedRlsSql {
  const dialect = options.dialect ?? options.rls?.dialect ?? "supabase";
  const input = {
    cwd: "",
    config: { rls: { ...options.rls, dialect } },
    target: "sql",
    dialect,
    rbac: false,
    check: false,
    skipClosures: false,
    inlineFunctions: false,
    write: false,
    ...(options.helpersOnly === true ? { helpersOnly: true } : {}),
    io: { stdout: () => undefined, stderr: () => undefined },
  } as const;
  try {
    const generateWith = generateOptions(input);
    if (isRefusal(generateWith)) {
      return { ok: false, refusal: generateWith.refusal };
    }
    const built = buildContext(input, policy, generateWith);
    if (isRefusal(built)) {
      return { ok: false, refusal: built.refusal };
    }
    const warnings: string[] = [];
    const generated = generateSql(input, policy, generateWith, built, warnings);
    if (isRefusal(generated)) {
      return { ok: false, refusal: generated.refusal };
    }
    const parts = generated.parts(generated.indexes);
    return {
      ok: true,
      text: generated.text,
      policies: generated.helpersOnly ? "" : parts.policies,
      helpers: parts.helpers,
      seeds: parts.seeds,
      grantKeys: generated.compiled.rolePermissions,
      warnings,
    };
  } catch (cause) {
    return { ok: false, refusal: describeError(cause) };
  }
}
