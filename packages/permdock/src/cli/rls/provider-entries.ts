import type { Policy } from "../../index.ts";
import type {
  SupabaseManifest,
  SupabaseManifestFieldView,
  SupabaseManifestFieldWrite,
  SupabaseManifestLoggedRead,
} from "../../supabase/manifest.ts";
import type { PermDockConfig } from "../types.ts";

import { listPermissions } from "../../core/permission-registry.ts";
import { qualifySqlTable } from "../../core/sql.ts";
import { CliError } from "../core/errors.ts";
import { commandFor, compileGrants } from "../sql/compile.ts";
import { loggedReadFunction } from "../sql/names.ts";
import { helperSchema } from "../sql/quote.ts";
import { tableNames } from "../sql/tables.ts";
import { fieldWriteGuards } from "./field-writes.ts";
import { fieldViews } from "./fields.ts";
import { buildContext } from "./generate-context.ts";
import { generateOptions, isRefusal } from "./generate-options.ts";
import { loggedReadEntries } from "./logged-reads.ts";

/**
 * The `rls` entries `authorizationProvider` maps to better-supabase's reads and
 * writes.
 */
export type ProviderEntries = {
  readonly fieldWrites?: readonly SupabaseManifestFieldWrite[];
  readonly fieldViews?: readonly SupabaseManifestFieldView[];
  readonly loggedReads?: readonly SupabaseManifestLoggedRead[];
};

const byTable = <T extends { readonly table: string }>(a: T, b: T): number =>
  a.table < b.table ? -1 : a.table > b.table ? 1 : 0;

/**
 * The field-write triggers, field views and logged-read functions that `rls
 * generate` writes for `policy`, compiled the same way. Each list is absent
 * when the config writes none of its kind.
 */
export function providerEntries(
  config: PermDockConfig,
  policy: Policy,
  cwd: string,
): ProviderEntries {
  const generate = {
    cwd,
    config,
    target: "sql",
    dialect: config.rls?.dialect ?? "supabase",
    rbac: false,
    check: false,
    skipClosures: true,
    inlineFunctions: false,
    io: { stdout: () => undefined, stderr: () => undefined },
  } as const;
  const options = generateOptions(generate);
  if (isRefusal(options)) {
    throw new CliError("usage", options.refusal, { code: "invalid_value" });
  }
  const built = buildContext(generate, policy, options);
  if (isRefusal(built)) {
    throw new CliError("usage", built.refusal, { code: "invalid_value" });
  }
  const { ctx } = built;
  const tables = tableNames(config.rls?.tables);
  const logged = loggedReadEntries(policy, ctx, tables, []);
  const needsGrants = options.fieldWrites || options.fieldsMode !== undefined;
  const compiled = needsGrants
    ? compileGrants(policy, ctx, tables, [], true)
    : undefined;
  const writes =
    compiled === undefined || !options.fieldWrites
      ? []
      : fieldWriteGuards(policy, ctx, compiled.branches)
          .map((guard) => ({
            table: qualifySqlTable(guard.table),
            columns: [
              ...new Set(guard.columns.map((column) => column.name)),
            ].toSorted(),
          }))
          .toSorted(byTable);
  const views =
    compiled === undefined || options.fieldsMode === undefined
      ? []
      : fieldViews(
          policy,
          ctx,
          compiled.branches,
          {
            revokeColumns: options.revokeColumns,
            mask: options.fieldsMode === "mask",
            ...(options.fieldsColumn === undefined
              ? {}
              : { fieldsColumn: options.fieldsColumn }),
          },
          [],
        )
          .map((view) => ({
            table: qualifySqlTable(view.table),
            view: qualifySqlTable(view.view),
            ...(view.fieldsColumn === undefined
              ? {}
              : { fieldsColumn: view.fieldsColumn }),
          }))
          .toSorted(byTable);
  const actions = config.rls?.actions;
  const reads = logged
    .map((entry) => ({
      table: qualifySqlTable(entry.table),
      resource: entry.resource,
      function: `${helperSchema(ctx)}.${loggedReadFunction(entry.resource)}`,
      permissions: listPermissions(policy.permissions)
        .filter(
          (leaf) =>
            leaf.resource === entry.resource &&
            commandFor(leaf.action, actions) === "select",
        )
        .map((leaf) => leaf.key)
        .toSorted(),
    }))
    .toSorted(byTable);
  return {
    ...(writes.length === 0 ? {} : { fieldWrites: writes }),
    ...(views.length === 0 ? {} : { fieldViews: views }),
    ...(reads.length === 0 ? {} : { loggedReads: reads }),
  };
}

/**
 * `manifest` with `rls.fieldWrites`, `rls.fieldViews` and `rls.loggedReads`
 * from the policy. A policy or config the generator refuses adds none, as `rls
 * generate` reports the refusal itself.
 */
export function withProviderEntries<M extends SupabaseManifest>(
  cwd: string,
  config: PermDockConfig,
  policy: Policy,
  manifest: M,
): M {
  let entries: ProviderEntries;
  try {
    entries = providerEntries(config, policy, cwd);
  } catch (error) {
    if (error instanceof CliError) {
      return manifest;
    }
    throw error;
  }
  return { ...manifest, rls: { ...manifest.rls, ...entries } };
}
