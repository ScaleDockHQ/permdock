import { basename } from "node:path";

import type { Policy } from "../../index.ts";
import type { CompiledBranch, CompiledGrants } from "../sql/compile.ts";
import type { RlsSqlContext } from "../sql/context.ts";
import type { PermDockConfig, RlsShimsConfig } from "../types.ts";
import type { GenerateContext } from "./generate-context.ts";
import type {
  GenerateOptions,
  Refusal,
  RlsGenerateInput,
} from "./generate-options.ts";
import type { SplitSql } from "./generate-output.ts";
import type { GeneratedPolicies } from "./generate-policies.ts";
import type { RolePermission } from "./helpers.ts";
import type { IndexTarget } from "./indexes.ts";

import { compact } from "../../core/compact.ts";
import { renamedKeys } from "../../core/permission-registry.ts";
import { qualifySqlTable } from "../../core/sql.ts";
import { listPermissions } from "../../index.ts";
import { describeError } from "../core/errors.ts";
import { nonEmptyOr } from "../core/non-empty.ts";
import { compileGrants, loggedReadResources } from "../sql/compile.ts";
import { INDEXES_MARKER, SEEDS_MARKER } from "../sql/markers.ts";
import { graphHelper, loggedReadFunction, scopeTable } from "../sql/names.ts";
import { quoteQualified } from "../sql/quote.ts";
import {
  ASSURANCE_HELPER,
  SESSION_LIVE_HELPER,
  USER_ID_HELPER,
  assuranceHelperSql,
  sessionLiveHelperSql,
} from "../sql/subject.ts";
import { tableNames } from "../sql/tables.ts";
import { approvalsSql } from "./approvals.ts";
import { assignmentSql } from "./assignments.ts";
import { backfillSql } from "./backfill.ts";
import { breakGlassEntries, breakGlassSql } from "./break-glass.ts";
import { isContactSql } from "./contact-writes.ts";
import {
  defaultOut,
  dialectRoles,
  emitDrizzle,
  emitPrisma,
  emitSql,
  migrationOut,
  migrationSql,
  policySql,
} from "./emit.ts";
import { fieldWriteGuards, fieldWritesSql } from "./field-writes.ts";
import { publicViewsSql, rowBranches } from "./fields.ts";
import { treeHelperSql, walkChainSql } from "./follows.ts";
import { isRefusal, splitsPart } from "./generate-options.ts";
import { generatePolicies, withHelperTables } from "./generate-policies.ts";
import { closureBackfillSql, graphSql } from "./graph.ts";
import { bootstrapPermissionsSql } from "./helper-bootstrap.ts";
import { helpersSql, seedSql } from "./helpers.ts";
import { indexTargets, indexesSql } from "./indexes.ts";
import {
  loggedReadEntries,
  loggedReadsSql,
  readAuditOptions,
} from "./logged-reads.ts";
import { lookupViews, lookupViewsSql } from "./lookups.ts";
import { minimizeHelpers } from "./minimal-helpers.ts";
import { ownershipSql } from "./ownership.ts";
import { permissionHoldersSql } from "./permission-holders.ts";
import { permissionHelpersSql } from "./permission-keys.ts";
import {
  actorMayWriteSql,
  isReadOnlyActorPolicy,
  readOnlyActorKinds,
} from "./policies.ts";
import { rbacScaffold } from "./rbac.ts";
import { reachableHelperSql } from "./reachable.ts";
import { storageResources } from "./realtime-storage.ts";
import { CANDIDATES, inheritTargets, rowHelpersSql } from "./rows.ts";
import { mergeIndexTargets, ruleIndexTargets } from "./rule-indexes.ts";
import { shimGrants, shimsSql } from "./shims.ts";
import { auditSql, generatedTables, triggersSql } from "./triggers.ts";

export type GeneratedSql = GeneratedPolicies & {
  readonly text: string;
  /**
   * For Drizzle and Prisma, the SQL written next to `text`; empty for `--target
   * sql`.
   */
  readonly migration: string;
  readonly migrationRel: string | undefined;
  readonly outRel: string;
  readonly backfill: string | undefined;
  /** The index targets before `--db-url-stdin` prunes them. */
  readonly indexes: readonly IndexTarget[];
  /** Each `--split` part's SQL, with the indexes left after `--db-url-stdin`. */
  readonly parts: (indexes: readonly IndexTarget[]) => SplitSql;
};

type Preflight = {
  readonly backfill: string | undefined;
  readonly jsonSchema: NonNullable<PermDockConfig["rls"]>["jsonSchema"];
};

/**
 * The checks that need the SQL context: `--backfill-out`,
 * `rls.anonymousSignIns`, `rls.jsonSchema`.
 */
function preflight(
  input: RlsGenerateInput,
  { ctx }: GenerateContext,
): Preflight | Refusal {
  const rls = input.config.rls;
  const from =
    typeof rls?.customRoles === "object" ? rls.customRoles.from : undefined;
  if (input.backfillOut !== undefined && from === undefined) {
    return {
      refusal:
        "rls({ seeds: { backfill } }) needs rls.customRoles.from in permdock.config.ts",
    };
  }
  let backfill: string | undefined;
  if (from !== undefined) {
    try {
      backfill = backfillSql(ctx, from, rls?.migrate);
    } catch (cause) {
      return { refusal: describeError(cause) };
    }
  }
  if (ctx.anonymousSignIns === "deny" && ctx.dialect !== "supabase") {
    return {
      refusal: `rls.anonymousSignIns needs --dialect supabase (got ${ctx.dialect})`,
    };
  }
  // A config file is untyped JavaScript, so 'auto' still arrives at run time.
  const jsonSchema: unknown = rls?.jsonSchema;
  if (jsonSchema === "auto") {
    return {
      refusal:
        "rls.jsonSchema: 'auto' is not supported. Set true or false. 'auto' needed a do block, which a schema file cannot carry.",
    };
  }
  if (jsonSchema !== undefined && typeof jsonSchema !== "boolean") {
    return {
      refusal: `rls.jsonSchema must be true or false (got ${JSON.stringify(jsonSchema)})`,
    };
  }
  return {
    backfill,
    jsonSchema: typeof jsonSchema === "boolean" ? jsonSchema : undefined,
  };
}

function rbacPart(
  input: RlsGenerateInput,
  policy: Policy,
  { ctx, schema, authorize }: GenerateContext,
  warnings: string[],
): ReturnType<typeof rbacScaffold> | undefined {
  const rootMapped =
    ctx.scopes[0] === undefined
      ? undefined
      : scopeTable(ctx, ctx.scopes[0].name);
  const rootTable =
    rootMapped === undefined
      ? undefined
      : { ...rootMapped.table, tenant: rootMapped.column };
  const rbac = input.rbac
    ? rbacScaffold(policy, {
        schema,
        authorize,
        ...(rootTable === undefined ? {} : { memberships: rootTable }),
        ...(ctx.scopes[0] === undefined ? {} : { scope: ctx.scopes[0].name }),
        ...(ctx.customRoles === undefined
          ? {}
          : {
              customRoles: {
                declared: ctx.customRoles.declared,
                ...(ctx.customRoles.levels === true
                  ? { levels: true as const }
                  : {}),
              },
            }),
        context: ctx,
      })
    : undefined;
  if (rbac !== undefined) {
    warnings.push(...rbac.warnings);
  }
  if (input.rbac) {
    warnings.push(
      "the token hook that writes user_role and memberships comes from permdock generate",
    );
  }
  return rbac;
}

/** The ownership, approval store, graph, row-helper and break-glass sections. */
function sectionsSql(
  input: RlsGenerateInput,
  policy: Policy,
  options: GenerateOptions,
  built: GenerateContext,
  generated: GeneratedPolicies,
  jsonSchema: Preflight["jsonSchema"],
  warnings: string[],
): readonly (string | undefined)[] | Refusal {
  const rls = input.config.rls;
  const { ctx, graph, ownership } = built;
  const { compiled } = generated;
  const owned = [ownershipSql(ctx), assignmentSql(ctx)]
    .filter((part) => part !== "")
    .join("\n");
  if (
    ctx.assignments !== undefined &&
    (ownership === undefined || ownership.assigns.length === 0)
  ) {
    warnings.push(
      "rls.assignments needs a role that declares assigns: no assignment trigger is written",
    );
  }
  let approvals: string | undefined;
  try {
    approvals = approvalsSql(
      ctx,
      rls?.approvals,
      jsonSchema ?? false,
      readOnlyActorKinds(rls?.readOnlyActors) !== undefined,
    );
  } catch (cause) {
    return { refusal: describeError(cause) };
  }
  if (
    typeof rls?.approvals === "object" &&
    rls.approvals.delegations === true &&
    ctx.authorize !== "database"
  ) {
    warnings.push(
      "rls.approvals.delegations with --authorize jwt: permdock_is_approver cannot read a delegator's permissions from the caller's token, so in SQL a cover never satisfies a holder() approver; approvalsHandler still does",
    );
  }
  const graphed = graphSql(ctx, graph, tableNames(rls?.tables));
  let rowHelpers = "";
  const storageRows = storageResources(rls?.storage);
  const asked = rls?.rowHelpers;
  const logged = [...loggedReadResources(policy)];
  const select =
    asked === true ? true : [...(asked ?? []), ...storageRows, ...logged];
  if (
    asked !== undefined ||
    inheritTargets(policy).length > 0 ||
    storageRows.length > 0 ||
    logged.length > 0
  ) {
    const readable = (grants: CompiledGrants): readonly CompiledBranch[] => [
      ...(options.fieldsMode === undefined
        ? grants.branches
        : rowBranches(grants.branches, { reads: true, writes: false })),
      ...grants.actionBranches,
    ];
    try {
      const rowCtx = { ...ctx, reuseMemo: true as const, memoTouches: [] };
      const narrowed = compileGrants(
        policy,
        { ...rowCtx, candidates: CANDIDATES },
        tableNames(rls?.tables),
        [],
        input.skipClosures,
        true,
      );
      rowHelpers = rowHelpersSql(
        rowCtx,
        policy,
        readable(compiled),
        select,
        tableNames(rls?.tables),
        warnings,
        readable(narrowed),
        narrowed.approvalBranches,
      );
    } catch (cause) {
      return { refusal: describeError(cause) };
    }
  }
  const glass = breakGlassEntries(policy, tableNames(rls?.tables));
  let reads = "";
  try {
    const entries = loggedReadEntries(
      policy,
      ctx,
      tableNames(rls?.tables),
      glass,
    );
    reads = loggedReadsSql(ctx, entries, readAuditOptions(rls?.readAudit));
    for (const entry of entries) {
      warnings.push(
        `${entry.resource} logs reads: no select policy is written; read it with rpc('${loggedReadFunction(entry.resource)}') (POST)${entry.breakGlass === undefined ? "" : ", which also takes its break-glass reads"}`,
      );
    }
  } catch (cause) {
    return { refusal: describeError(cause) };
  }
  if (rls?.readAudit !== undefined && logged.length === 0) {
    warnings.push(
      "rls.readAudit applies to resources that declare audit: { reads: 'logged' }, and none does",
    );
  }
  const breakGlass = breakGlassSql(
    ctx,
    glass.filter((entry) => !logged.includes(entry.resource)),
  );
  const chain = walkChainSql(
    ctx,
    policy,
    rls?.tables,
    typeof rls?.approvals === "object" && rls.approvals.delegations === true,
  );
  const tree = treeHelperSql(ctx, policy, rls?.tables, rls?.treeValues);
  const publicViews = publicViewsSql(policy, tableNames(rls?.tables));
  return [
    approvals,
    owned === "" ? undefined : owned,
    graphed === "" ? undefined : graphed,
    breakGlass === "" ? undefined : breakGlass,
    rowHelpers === "" ? undefined : rowHelpers,
    reads === "" ? undefined : reads,
    chain === "" ? undefined : chain,
    tree === "" ? undefined : tree,
    publicViews === "" ? undefined : publicViews,
  ];
}

/**
 * Whether `anon` calls a helper: `rls.anonExecute`, an anon field view or an
 * anon branch reading the user id.
 */
function anonExecutes(
  input: RlsGenerateInput,
  { compiled, views }: GeneratedPolicies,
): boolean {
  return (
    input.config.rls?.anonExecute === true ||
    views.some((view) => view.roles.includes("anon")) ||
    compiled.branches.some(
      (branch) =>
        branch.roles.includes("anon") &&
        [branch.access, branch.using, branch.check].some(
          (sql) => sql?.includes(USER_ID_HELPER) === true,
        ),
    )
  );
}

type Preamble = { readonly preamble: string; readonly audit: string };

/**
 * Everything before the table policies: helpers, sections, shims, scaffold and
 * triggers.
 */
function preambleSql(
  input: RlsGenerateInput,
  policy: Policy,
  options: GenerateOptions,
  built: GenerateContext,
  generated: GeneratedPolicies,
  jsonSchema: Preflight["jsonSchema"],
  warnings: string[],
): Preamble | Refusal {
  const rls = input.config.rls;
  const { ctx } = built;
  const { compiled } = generated;
  const rbac = rbacPart(input, policy, built, warnings);
  const sections = sectionsSql(
    input,
    policy,
    options,
    built,
    generated,
    jsonSchema,
    warnings,
  );
  if (isRefusal(sections)) {
    return sections;
  }
  const configured = rls?.shims;
  const shimsConfig: RlsShimsConfig | undefined =
    typeof configured === "object"
      ? configured
      : configured === true || input.shims === true
        ? {}
        : undefined;
  if (shimsConfig !== undefined && rls?.migrate === undefined) {
    return {
      refusal:
        "PermDock CLI: rls.shims needs rls.migrate.helpers in permdock.config.ts",
    };
  }
  const renamed = Object.fromEntries(
    renamedKeys(policy.vocabulary.permissions),
  );
  const grants = shimGrants(
    compiled.rolePermissions,
    compiled.conditionedKeys,
    renamed,
  );
  const anonExecute = anonExecutes(input, generated);
  const actorKinds = readOnlyActorKinds(rls?.readOnlyActors);
  const usesLiveSession =
    ctx.liveSessions === "permdock" ||
    compiled.branches.some((branch) =>
      [branch.access, branch.using, branch.check].some(
        (sql) => sql?.includes(SESSION_LIVE_HELPER) === true,
      ),
    );
  const usesAssurance = compiled.branches.some((branch) =>
    [branch.access, branch.using, branch.check].some(
      (sql) => sql?.includes(ASSURANCE_HELPER) === true,
    ),
  );
  const shims =
    shimsConfig === undefined || rls?.migrate === undefined
      ? undefined
      : shimsSql(ctx, rls.migrate, shimsConfig, renamed, grants);
  const core = [
    rbac?.head,
    helpersSql(ctx, compiled.rolePermissions, {
      levelReach: compiled.levelReach,
      permissions: listPermissions(policy.permissions)
        .map((leaf) => leaf.key)
        .toSorted(),
      userRoles: !input.rbac,
      anonExecute,
      withoutSeeds: splitsPart(input.split, "seeds"),
      ...(rls?.trustedReaders === undefined
        ? {}
        : { trustedReaders: rls.trustedReaders }),
    }),
    compiled.assuredKeys.size > 0 && ctx.tenantAuthentication === undefined
      ? assuranceHelperSql(ctx)
      : undefined,
    permissionHelpersSql(
      ctx,
      grants,
      renamed,
      anonExecute,
      compiled.assuredKeys,
    ),
    reachableHelperSql(ctx, policy, anonExecute),
    ctx.dialect === "supabase"
      ? bootstrapPermissionsSql(
          ctx,
          listPermissions(policy.permissions)
            .map((leaf) => leaf.key)
            .toSorted(),
        )
      : undefined,
    nonEmptyOr(permissionHoldersSql(ctx), undefined),
    actorKinds === undefined ? undefined : actorMayWriteSql(ctx, actorKinds),
    nonEmptyOr(isContactSql(ctx), undefined),
    usesLiveSession ? sessionLiveHelperSql(ctx) : undefined,
    usesAssurance &&
    compiled.assuredKeys.size === 0 &&
    ctx.tenantAuthentication === undefined
      ? assuranceHelperSql(ctx)
      : undefined,
    ...sections,
    shims,
    rbac?.tail,
  ]
    .filter((part): part is string => part !== undefined)
    .join("\n");
  const created = generatedTables(core, built.schema);
  let ownTriggers: string;
  let audit: string;
  let fieldWrites = "";
  let lookups = "";
  try {
    ownTriggers = triggersSql(rls?.triggers, built.schema, created);
    audit = auditSql(rls?.audit, built.schema, created);
    if (options.fieldWrites) {
      const guards = fieldWriteGuards(policy, ctx, compiled.branches);
      fieldWrites = fieldWritesSql(ctx, guards);
      if (guards.length === 0) {
        warnings.push(
          "rls.fieldWrites: no update or create grant limits a column, so no field-write trigger is written",
        );
      }
    }
    lookups = lookupViewsSql(
      lookupViews(policy, ctx, compiled.lookupBranches, warnings),
    );
  } catch (cause) {
    return { refusal: describeError(cause) };
  }
  const seedsSplit = splitsPart(input.split, "seeds");
  const closure =
    seedsSplit || ctx.seeds === "view"
      ? ""
      : closureBackfillSql(ctx, built.graph, tableNames(rls?.tables));
  return {
    preamble: [
      core,
      ownTriggers,
      fieldWrites,
      lookups,
      seedsSplit ? "" : audit,
      closure,
    ]
      .filter((part) => part !== "")
      .join("\n"),
    audit,
  };
}

function seedsBody(
  ctx: RlsSqlContext,
  schema: string,
  rows: readonly RolePermission[],
  closure: string,
): string {
  let body: string;
  switch (ctx.seeds) {
    case "function":
      body = `select ${quoteQualified(`${schema}.seed`)}();`;
      break;
    case "view":
      body =
        ctx.staticGrants === "ref"
          ? "-- rls.staticGrants: 'ref': load the policy bundle with permdock policy bundle --kind sql"
          : "-- rls.seeds: 'view': the role_permissions rows are in the helpers part";
      break;
    case undefined:
      body = seedSql(ctx, rows);
      break;
    default: {
      const exhaustive: never = ctx.seeds;
      return exhaustive;
    }
  }
  return closure === "" ? body : `${body}\n${closure}`;
}

function forceWarnings({ graph }: GenerateContext, warnings: string[]): void {
  for (const entry of graph.values()) {
    const own = [...entry.relations].filter(
      (name) => !("edge" in (entry.node.relations[name] ?? {})),
    );
    if (own.length > 0) {
      warnings.push(
        `--force: ${entry.node.name} relations ${own.join(", ")} are read from the ${entry.node.name} table itself, so ${graphHelper(entry.node.name)} would recurse through its own policy; keep ${entry.node.name} unforced or move them to edge tables`,
      );
    }
  }
}

/**
 * The row columns that belong to a table. With `rls.tables` set, a resource it
 * does not name is a table only when generated policies are written for it;
 * with `--helpers-only` it has none, so it gets no index.
 */
function tableColumns(
  rowColumns: GeneratedPolicies["compiled"]["rowColumns"],
  tables: Readonly<Record<string, string>> | undefined,
  helpersOnly: boolean,
  warnings: string[],
): GeneratedPolicies["compiled"]["rowColumns"] {
  if (tables === undefined) {
    return rowColumns;
  }
  const unmapped = [
    ...new Set(
      rowColumns
        .map((item) => item.resource)
        .filter((resource) => !Object.hasOwn(tables, resource)),
    ),
  ].toSorted();
  if (unmapped.length === 0) {
    return rowColumns;
  }
  if (helpersOnly) {
    warnings.push(
      `no index is suggested for resources without an rls.tables entry: ${unmapped.join(", ")}; map each one that is a table`,
    );
    return rowColumns.filter((item) => Object.hasOwn(tables, item.resource));
  }
  warnings.push(
    `policies for resources without an rls.tables entry target a table named after the resource: ${unmapped.map((resource) => qualifySqlTable(resource)).join(", ")}; map each one to its table`,
  );
  return rowColumns;
}

/** The `--target` file, and for Drizzle and Prisma the SQL migration beside it. */
function emitTarget(
  input: RlsGenerateInput,
  built: GenerateContext,
  generated: GeneratedPolicies,
  preamble: string,
): Pick<GeneratedSql, "text" | "migration" | "migrationRel" | "outRel"> {
  const rls = input.config.rls;
  const { ctx } = built;
  const { policies, force, views, helperTables, actorGuards } = generated;
  const outRel = input.out ?? rls?.out ?? defaultOut(input.target);
  // Prisma policy blocks are permissive only, so the restrictive guards go in the migration.
  const prismaGuards =
    input.target === "prisma" ? policies.filter(isReadOnlyActorPolicy) : [];
  const migration =
    input.target === "sql"
      ? ""
      : dialectRoles(
          migrationSql(
            policies,
            withHelperTables(
              withHelperTables(preamble, helperTables),
              prismaGuards.length === 0
                ? undefined
                : prismaGuards.map((item) => policySql(item)).join("\n"),
            ),
            force,
            views,
          ),
          ctx.dialect,
        );
  const migrationRel = migration === "" ? undefined : migrationOut(outRel);
  const helpers =
    migrationRel === undefined ? undefined : basename(migrationRel);
  let text: string;
  switch (input.target) {
    case "sql":
      text = dialectRoles(
        withHelperTables(
          withHelperTables(
            emitSql(policies, preamble, force, views),
            helperTables,
          ),
          actorGuards,
        ),
        ctx.dialect,
      );
      break;
    case "drizzle":
      text = emitDrizzle(
        policies,
        compact({
          dialect: ctx.dialect,
          schema: rls?.drizzle?.schema,
          exports: rls?.drizzle?.exports,
          helpers,
        }),
      );
      break;
    case "prisma":
      text = emitPrisma(
        policies.filter((item) => !isReadOnlyActorPolicy(item)),
        compact({ models: rls?.prisma?.models, helpers }),
      );
      break;
    default: {
      const exhaustive: never = input.target;
      return exhaustive;
    }
  }
  return { text, migration, migrationRel, outRel };
}

/**
 * The generated SQL for one run, before `--db-url-stdin` prunes the index
 * targets.
 */
export function generateSql(
  input: RlsGenerateInput,
  policy: Policy,
  options: GenerateOptions,
  built: GenerateContext,
  warnings: string[],
): GeneratedSql | Refusal {
  const rls = input.config.rls;
  const { ctx } = built;
  const checked = preflight(input, built);
  if (isRefusal(checked)) {
    return checked;
  }
  const { jsonSchema } = checked;
  if (
    jsonSchema !== undefined &&
    jsonSchema !== false &&
    (rls?.approvals === undefined ||
      rls.approvals === false ||
      (typeof rls.approvals === "object" && rls.approvals.store === false))
  ) {
    warnings.push(
      "rls.jsonSchema constrains the approval store's body, which needs rls.approvals: true; nothing else is jsonb",
    );
  }
  const generated = generatePolicies(input, policy, options, built, warnings);
  if (isRefusal(generated)) {
    return generated;
  }
  const assembled = preambleSql(
    input,
    policy,
    options,
    built,
    generated,
    jsonSchema,
    warnings,
  );
  if (isRefusal(assembled)) {
    return assembled;
  }
  const { preamble, audit } = assembled;
  if (generated.force) {
    forceWarnings(built, warnings);
  }
  const {
    parentPolicies,
    followPolicies: childPolicies,
    force,
    views,
    helperTables,
    realtimePolicies,
    storagePolicies,
    helpersOnly,
    actorGuards,
  } = generated;
  const seedsSplit = splitsPart(input.split, "seeds");
  const managedTables = [
    ...new Set(parentPolicies.map((item) => qualifySqlTable(item.table))),
  ].toSorted();
  const perTablePolicies: Record<string, string> = {};
  for (const table of managedTables) {
    const items = parentPolicies.filter(
      (item) => qualifySqlTable(item.table) === table,
    );
    const tableViews = views.filter(
      (view) => qualifySqlTable(view.table) === table,
    );
    perTablePolicies[table] = dialectRoles(
      emitSql(items, "", force, tableViews),
      ctx.dialect,
    );
  }
  const fullHelpersSql = dialectRoles(
    emitSql([], preamble, false, helpersOnly ? views : []),
    ctx.dialect,
  );
  const policiesPartText = dialectRoles(
    withHelperTables(
      withHelperTables(emitSql(parentPolicies, "", force, views), helperTables),
      actorGuards,
    ),
    ctx.dialect,
  );
  const minimizePolicyText = dialectRoles(
    [
      policiesPartText,
      childPolicies.length === 0
        ? undefined
        : emitSql(childPolicies, "", force, []),
      realtimePolicies,
      storagePolicies,
    ]
      .filter((part): part is string => part !== undefined && part !== "")
      .join("\n"),
    ctx.dialect,
  );
  const minimizeOptions = {
    policySql: minimizePolicyText,
    providerRequires: [
      "permdock_has",
      "permdock_user_id",
      "permdock_subject",
      "permdock_bootstrap_permissions",
      "permdock_actor_may_write",
    ],
    hooks:
      input.config.supabase?.hook === undefined
        ? []
        : [
            "custom_access_token_hook",
            ...built.ctx.scopes.map((scope) => `member_${scope.name}_ids_for`),
          ],
    ...(input.externalSql === undefined || input.externalSql.length === 0
      ? {}
      : { externalSql: input.externalSql }),
    ...(rls?.retainHelpers === undefined ? {} : { retain: rls.retainHelpers }),
  };
  const effectivePreamble =
    rls?.helpersProfile === "minimal"
      ? minimizeHelpers(dialectRoles(preamble, ctx.dialect), minimizeOptions)
          .sql
      : preamble;
  const emitted = emitTarget(input, built, generated, effectivePreamble);
  const helpersSqlText =
    rls?.helpersProfile === "minimal"
      ? minimizeHelpers(fullHelpersSql, minimizeOptions).sql
      : fullHelpersSql;
  return {
    ...generated,
    ...emitted,
    backfill: checked.backfill,
    indexes: mergeIndexTargets(
      indexTargets(
        ctx,
        tableColumns(
          generated.compiled.rowColumns,
          tableNames(rls?.tables),
          helpersOnly,
          warnings,
        ),
      ),
      ruleIndexTargets(policy, {
        ...(rls?.tables === undefined ? {} : { tables: rls.tables }),
        ...(typeof rls?.approvals === "object" &&
        rls.approvals.managers !== undefined
          ? { managers: rls.approvals.managers }
          : {}),
      }),
    ),
    parts: (indexes) => ({
      policies: policiesPartText,
      declarativePolicies: dialectRoles(
        emitSql(parentPolicies, "", force, views),
        ctx.dialect,
      ),
      ...(managedTables.length === 0
        ? {}
        : { tablePolicies: perTablePolicies }),
      ...(childPolicies.length === 0
        ? {}
        : {
            follows: dialectRoles(
              emitSql(childPolicies, "", force, []),
              ctx.dialect,
            ),
          }),
      ...(realtimePolicies === undefined
        ? {}
        : { realtimePolicies: dialectRoles(realtimePolicies, ctx.dialect) }),
      ...(storagePolicies === undefined
        ? {}
        : { storagePolicies: dialectRoles(storagePolicies, ctx.dialect) }),
      helpers: helpersSqlText,
      ...(actorGuards === undefined
        ? {}
        : { readOnlyActors: dialectRoles(actorGuards, ctx.dialect) }),
      seeds: `${SEEDS_MARKER} schema=${built.schema}\n${seedsBody(
        ctx,
        built.schema,
        generated.compiled.rolePermissions,
        closureBackfillSql(ctx, built.graph, tableNames(rls?.tables)),
      )}\n${seedsSplit ? audit : ""}`,
      indexes: `${INDEXES_MARKER}\n${indexesSql(indexes)}\n`,
    }),
  };
}
