import type { Policy } from "../../index.ts";
import type {
  CompiledBranch,
  CompiledGrants,
  CompiledPolicy,
} from "../sql/compile.ts";
import type { SchemaWrite } from "../sql/schema-writes.ts";
import type { RlsTable, RlsTableOwnership } from "../types.ts";
import type { FieldView } from "./fields.ts";
import type { GenerateContext } from "./generate-context.ts";
import type {
  GenerateOptions,
  Refusal,
  RlsGenerateInput,
} from "./generate-options.ts";

import { compact } from "../../core/compact.ts";
import { policyRowConditionKeys } from "../../core/row-conditions.ts";
import { qualifySqlTable } from "../../core/sql.ts";
import { listPermissions } from "../../index.ts";
import { describeError } from "../core/errors.ts";
import { compileGrants, loggedReadResources } from "../sql/compile.ts";
import { scopeSources, scopeTable } from "../sql/names.ts";
import { qualified } from "../sql/quote.ts";
import { tableNames } from "../sql/tables.ts";
import { contactWritePolicies } from "./contact-writes.ts";
import { policySql } from "./emit.ts";
import { fieldViews, rowBranches } from "./fields.ts";
import { followPolicies } from "./follows.ts";
import {
  ACTOR_MAY_WRITE,
  assemblePolicies,
  readOnlyActorKinds,
  actorMayWriteCall,
  readOnlyActorPolicies,
} from "./policies.ts";
import { realtimeStoragePolicies } from "./realtime-storage.ts";
import { inheritTargets } from "./rows.ts";

export type OverlappingOwner = {
  readonly table: string;
  readonly owners: readonly string[];
  readonly reason: string;
};

export type GeneratedPolicies = {
  readonly compiled: CompiledGrants;
  readonly helpersOnly: boolean;
  /** Default ownership applied to tables without an explicit `ownership`. */
  readonly defaultOwnership: RlsTableOwnership;
  /** Effective per-table ownership (`schema.table` -> ownership). */
  readonly tableOwnership: Readonly<Record<string, RlsTableOwnership>>;
  /** Tables where multiple owners conflict (config or hand-written schema). */
  readonly overlappingOwners: readonly OverlappingOwner[];
  readonly force: boolean;
  readonly views: readonly FieldView[];
  /**
   * The table policies and the `follows` child policies, with the read-only
   * actor policies over them: the single-file output.
   */
  readonly policies: readonly CompiledPolicy[];
  /** The table policies alone: the `policies` part. */
  readonly parentPolicies: readonly CompiledPolicy[];
  /**
   * The `rls.tables.<resource>.follows` child policies: the `follows` part,
   * which is written with or without the `policies` part.
   */
  readonly followPolicies: readonly CompiledPolicy[];
  /** The `realtime.messages` and `storage.objects` policies. */
  readonly helperTables?: string;
  /** Plain `realtime.messages` policies, written under `<root>/realtime/`. */
  readonly realtimePolicies?: string;
  /** Plain `storage.objects` policies, written under `<root>/storage/`. */
  readonly storagePolicies?: string;
  /**
   * With `helpersOnly` and `rls.readOnlyActors`: the restrictive read-only
   * actor policies on the tables `rls.tables` names, as plain DDL, for the
   * helpers output.
   */
  readonly actorGuards?: string;
};

const ACTOR_GUARDS_HEADER =
  "-- rls.readOnlyActors with --helpers-only: restrictive policies on the write commands, which narrow the hand-written policies and grant nothing. Apply this after the migrations that create the tables.";

const SERVICE_TABLES_HEADER =
  "-- Supabase Realtime and Storage: rls.realtime and rls.storage. RLS on both tables is Supabase's.";

const REALTIME_HEADER = `-- Supabase Realtime policies from rls.realtime.
-- These policies sit outside the scoped declarative sync: pg-delta's shadow database has no realtime.messages.
-- Apply this file with an unscoped sync only where the Realtime service has created the table.`;

const STORAGE_HEADER = `-- Supabase Storage policies from rls.storage.
-- These policies sit outside the scoped declarative sync: pg-delta's shadow database has no storage.objects.
-- Apply this file with an unscoped sync only where the Storage service has created the table.`;

function serviceFile(
  header: string,
  items: readonly CompiledPolicy[],
): string | undefined {
  if (items.length === 0) {
    return undefined;
  }
  return `${header}\n${items.map((item) => policySql(item)).join("\n")}`;
}

/**
 * Appends the `realtime.messages` and `storage.objects` policies, which never
 * get `tableSql`.
 */
export function withHelperTables(
  sql: string,
  helperTables: string | undefined,
): string {
  if (helperTables === undefined) {
    return sql;
  }
  const tables = `${helperTables.trimEnd()}\n`;
  return sql.trim() === "" ? tables : `${sql.trimEnd()}\n\n${tables}`;
}

/**
 * The read-only actor policies `--helpers-only` writes: those on a table
 * `rls.tables` names. A resource it does not name has no known table, so its
 * write commands get a warning instead.
 */
function helpersOnlyActorGuards(
  guards: readonly CompiledPolicy[],
  tables: Readonly<Record<string, RlsTable>> | undefined,
  writes: readonly SchemaWrite[],
  passes: string,
  actorMayWrite: string,
  warnings: string[],
): readonly CompiledPolicy[] {
  const fromSchema = readOnlyActorPolicies(
    writes.flatMap((write) =>
      write.commands.map((command) => ({
        name: "",
        table: write.table,
        command,
        effect: "allow" as const,
        roles: ["authenticated"],
      })),
    ),
    passes,
  );
  const named = new Set([
    ...Object.values(tableNames(tables) ?? {}).map((table) =>
      qualifySqlTable(table),
    ),
    ...writes.map((write) => write.table),
  ]);
  const seen = new Set(
    fromSchema.map(
      (guard) => `${qualifySqlTable(guard.table)}\u0000${guard.command}`,
    ),
  );
  const kept = [
    ...guards.filter(
      (guard) =>
        named.has(qualifySqlTable(guard.table)) &&
        !seen.has(`${qualifySqlTable(guard.table)}\u0000${guard.command}`),
    ),
    ...fromSchema,
  ];
  const unmapped = [
    ...new Set(
      guards
        .filter((guard) => !named.has(qualifySqlTable(guard.table)))
        .map((guard) => qualifySqlTable(guard.table)),
    ),
  ].toSorted();
  if (unmapped.length > 0) {
    warnings.push(
      `rls.readOnlyActors with --helpers-only writes read-only actor policies only on tables rls.tables names; for ${unmapped.join(", ")}, name the table in rls.tables, or add \`and (select ${actorMayWrite}())\` to each hand-written insert, update and delete policy`,
    );
  }
  return kept;
}

function databaseModeWarnings(
  policy: Policy,
  { ctx }: GenerateContext,
  warnings: string[],
): void {
  if (ctx.authorize !== "database") {
    return;
  }
  for (const { name } of ctx.scopes) {
    const needs = policy.grants.some((grant) => grant.scope === name);
    if (
      needs &&
      scopeTable(ctx, name) === undefined &&
      scopeSources(ctx, name).length === 0
    ) {
      warnings.push(
        `${name}-scoped grants read the ${name} memberships table in database mode: set rls.memberships.scopes.${name}, rls.membershipSources or supabase.hook.memberships (or --memberships for the first scope), otherwise they deny`,
      );
    }
  }
}

function resolveTableOwnership(
  input: RlsGenerateInput,
  warnings: string[],
): {
  readonly defaultOwnership: RlsTableOwnership;
  readonly byTable: ReadonlyMap<string, RlsTableOwnership>;
  readonly overlappingOwners: readonly OverlappingOwner[];
  readonly ownershipOf: (table: string) => RlsTableOwnership;
} {
  const rls = input.config.rls;
  const defaultOwnership: RlsTableOwnership =
    input.helpersOnly === true
      ? "helpers-only"
      : (rls?.ownership ??
        (rls?.helpersOnly === true ? "helpers-only" : "managed"));
  const byTable = new Map<string, RlsTableOwnership>();
  const declaredByTable = new Map<
    string,
    { readonly resource: string; readonly ownership: RlsTableOwnership }[]
  >();
  for (const [resource, entry] of Object.entries(rls?.tables ?? {})) {
    if (
      typeof entry !== "object" ||
      !("ownership" in entry) ||
      entry.ownership === undefined
    ) {
      continue;
    }
    const tableName = qualifySqlTable(entry.table ?? resource);
    const existing = declaredByTable.get(tableName) ?? [];
    existing.push({ resource, ownership: entry.ownership });
    declaredByTable.set(tableName, existing);
    if (!byTable.has(tableName)) {
      byTable.set(tableName, entry.ownership);
    }
  }
  const overlappingOwners: OverlappingOwner[] = [];
  for (const [table, entries] of declaredByTable) {
    const distinct = [...new Set(entries.map((item) => item.ownership))];
    if (distinct.length > 1) {
      const owners = entries.map(
        (item) => `${item.resource} (${item.ownership})`,
      );
      const reason = `conflicting ownership declarations in rls.tables for ${table}: ${owners.join(", ")}`;
      overlappingOwners.push({ table, owners, reason });
      warnings.push(`overlapping owners on ${table}: ${reason}`);
    }
  }
  const ownershipOf = (table: string): RlsTableOwnership =>
    byTable.get(qualifySqlTable(table)) ?? defaultOwnership;

  for (const write of input.schemaWrites ?? []) {
    const table = qualifySqlTable(write.table);
    if (ownershipOf(table) === "managed") {
      const owners = ["permdock (managed)", "app (schema write policies)"];
      const reason = `${table} is configured as managed but already has hand-written write policies in schema files`;
      overlappingOwners.push({ table, owners, reason });
      warnings.push(`overlapping owners on ${table}: ${reason}`);
    }
  }
  return { defaultOwnership, byTable, overlappingOwners, ownershipOf };
}

/**
 * The grants compiled into table policies, and the Realtime and Storage
 * policies beside them.
 */
export function generatePolicies(
  input: RlsGenerateInput,
  policy: Policy,
  options: GenerateOptions,
  built: GenerateContext,
  warnings: string[],
): GeneratedPolicies | Refusal {
  const rls = input.config.rls;
  const { ctx } = built;
  const { fieldsMode, revokeColumns } = options;
  databaseModeWarnings(policy, built, warnings);
  const compiled = compileGrants(
    policy,
    ctx,
    tableNames(rls?.tables),
    warnings,
    input.skipClosures,
    rls?.rowHelpers !== undefined || inheritTargets(policy).length > 0,
  );
  const { defaultOwnership, byTable, overlappingOwners, ownershipOf } =
    resolveTableOwnership(input, warnings);
  const hasExplicitManaged = [...byTable.values()].includes("managed");
  const helpersOnly =
    defaultOwnership === "helpers-only" && !hasExplicitManaged;
  const allNonManaged = defaultOwnership !== "managed" && !hasExplicitManaged;
  if (helpersOnly && (input.target !== "sql" || revokeColumns)) {
    return {
      refusal:
        "rls.helpersOnly needs rls({ target: 'sql' }) and no rls.revokeColumns: the table grants are hand-written, so revoke the restricted columns there",
    };
  }
  if (
    ctx.contacts?.principals !== undefined &&
    ctx.authorize !== "database" &&
    input.config.supabase?.hook === undefined
  ) {
    warnings.push(
      "rls.contacts.table in jwt mode reads the principal_kind claim, which the token hook from supabase.hook writes; without supabase.hook, issue tokens with principal_kind: 'contact' for contacts or every contact writes as a user",
    );
  }
  if (helpersOnly && ctx.contacts?.principals !== undefined) {
    warnings.push(
      `rls.contacts.table with --helpers-only writes no contact policies: add \`and not (select ${qualified(ctx, "permdock_is_contact")}())\`, or a role check for contacts, to each hand-written insert, update and delete policy a contact must not use`,
    );
  }
  const views =
    fieldsMode === undefined
      ? []
      : fieldViews(
          policy,
          ctx,
          compiled.branches,
          {
            revokeColumns,
            helpersOnly,
            mask: fieldsMode === "mask",
            ...(options.fieldsColumn === undefined
              ? {}
              : { fieldsColumn: options.fieldsColumn }),
            actionBranches: compiled.actionBranches,
          },
          warnings,
        );
  const force = input.force === true || rls?.force === true;
  if (force && views.some((view) => view.companion !== undefined)) {
    warnings.push(
      "--force with --revoke-columns: each <table>_visible_fields companion reads as its owner, so its owner needs BYPASSRLS or the restricted columns read as null",
    );
  }
  const policyName = input.policyName ?? rls?.policyName;
  // A resource that logs reads has no select policy: every read goes through
  // permdock_read_<resource>, which logs it. Its select branches still feed
  // permitted_<resource>_rows.
  const logged = loggedReadResources(policy);
  const tableBranches = compiled.branches.filter(
    (branch) =>
      branch.command !== "select" ||
      branch.resource === undefined ||
      !logged.has(branch.resource),
  );
  const policyBranches =
    fieldsMode === undefined && !options.fieldWrites
      ? tableBranches
      : rowBranches(tableBranches, {
          reads: fieldsMode !== undefined,
          writes: options.fieldWrites,
        });
  const assembled = assemblePolicies(policyBranches, {
    perRole: input.policyPerRole === true || rls?.policyPerRole === true,
    ...(policyName === undefined ? {} : { name: policyName }),
  });
  const managedAssembled = assembled.filter(
    (item) => ownershipOf(item.table) === "managed",
  );
  const helpersOnlyAssembled = assembled.filter(
    (item) => ownershipOf(item.table) === "helpers-only",
  );
  const managedBranches = policyBranches.filter(
    (branch) => ownershipOf(branch.table) === "managed",
  );
  const actorKinds = readOnlyActorKinds(rls?.readOnlyActors);
  const helpersOnlyWrites = (input.schemaWrites ?? []).filter(
    (write) => ownershipOf(write.table) === "helpers-only",
  );
  const actorGuards =
    actorKinds === undefined ||
    (helpersOnlyAssembled.length === 0 && helpersOnlyWrites.length === 0)
      ? []
      : helpersOnlyActorGuards(
          readOnlyActorPolicies(helpersOnlyAssembled, actorMayWriteCall(ctx)),
          rls?.tables,
          helpersOnlyWrites,
          actorMayWriteCall(ctx),
          qualified(ctx, ACTOR_MAY_WRITE),
          warnings,
        );
  const withActors = (
    items: readonly CompiledPolicy[],
    guarded: readonly CompiledBranch[] = [],
  ): readonly CompiledPolicy[] => [
    ...items,
    ...(actorKinds === undefined
      ? []
      : readOnlyActorPolicies(items, actorMayWriteCall(ctx))),
    ...contactWritePolicies(ctx, items, guarded),
  ];
  let tablePolicies: readonly CompiledPolicy[];
  try {
    tablePolicies = realtimeStoragePolicies(
      ctx,
      {
        scopes: new Set(ctx.scopes.map((scope) => scope.name)),
        keys: new Set(
          listPermissions(policy.vocabulary.permissions).map(
            (leaf) => leaf.key,
          ),
        ),
        rowConditions: new Set(policyRowConditionKeys(policy)),
        ...(fieldsMode === undefined ? { branches: compiled.branches } : {}),
      },
      compact({ realtime: rls?.realtime, storage: rls?.storage }),
      warnings,
      policy,
    );
  } catch (cause) {
    return { refusal: describeError(cause) };
  }
  const realtimeSelected =
    rls?.services?.realtime ?? (!allNonManaged && rls?.realtime !== undefined);
  const storageSelected =
    rls?.services?.storage ?? (!allNonManaged && rls?.storage !== undefined);
  if (
    tablePolicies.length > 0 &&
    helpersOnly &&
    rls?.services?.realtime === undefined &&
    rls?.services?.storage === undefined
  ) {
    warnings.push(
      "rls.realtime and rls.storage add policies, and --helpers-only writes none: no realtime.messages or storage.objects policy is written",
    );
  }
  const selectedServiceBase = tablePolicies.filter((item) => {
    const table = qualifySqlTable(item.table);
    if (table === "realtime.messages") {
      return realtimeSelected;
    }
    if (table === "storage.objects") {
      return storageSelected;
    }
    return !allNonManaged;
  });
  const servicePolicies =
    selectedServiceBase.length === 0
      ? []
      : [
          ...selectedServiceBase,
          ...(actorKinds === undefined
            ? []
            : readOnlyActorPolicies(
                selectedServiceBase,
                actorMayWriteCall(ctx),
              )),
        ];
  const parentPolicies = withActors(managedAssembled, managedBranches);
  const childPolicies = withActors(
    followPolicies(ctx, policy, rls?.tables).filter(
      (item) => ownershipOf(item.table) === "managed",
    ),
  );
  const tableOwnership: Record<string, RlsTableOwnership> = {};
  for (const item of assembled) {
    const table = qualifySqlTable(item.table);
    tableOwnership[table] = ownershipOf(table);
  }
  for (const [table, own] of byTable) {
    tableOwnership[table] = own;
  }
  const generated = {
    compiled,
    helpersOnly,
    defaultOwnership,
    tableOwnership,
    overlappingOwners,
    force,
    views,
    policies: [...parentPolicies, ...childPolicies],
    parentPolicies,
    followPolicies: childPolicies,
    ...(actorGuards.length === 0
      ? {}
      : {
          actorGuards: [
            ACTOR_GUARDS_HEADER,
            ...actorGuards.map((item) => policySql(item)),
          ].join("\n"),
        }),
  };
  if (servicePolicies.length === 0) {
    return generated;
  }
  const realtimePolicies = serviceFile(
    REALTIME_HEADER,
    servicePolicies.filter(
      (item) => qualifySqlTable(item.table) === "realtime.messages",
    ),
  );
  const storagePolicies = serviceFile(
    STORAGE_HEADER,
    servicePolicies.filter(
      (item) => qualifySqlTable(item.table) === "storage.objects",
    ),
  );
  return {
    ...generated,
    helperTables: [
      SERVICE_TABLES_HEADER,
      ...servicePolicies.map(policySql),
    ].join("\n"),
    ...(realtimePolicies === undefined ? {} : { realtimePolicies }),
    ...(storagePolicies === undefined ? {} : { storagePolicies }),
  };
}
