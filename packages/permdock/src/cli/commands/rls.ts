import type { FlagValues } from "../core/command.ts";
import type { Leaf } from "../core/command.ts";
import type { CliContext } from "../core/context.ts";
import type { CommandResult } from "../core/result.ts";
import type { RlsRunInput } from "../rls/rls.ts";

import { parseLeaf } from "../core/args.ts";
import { defineLeaf } from "../core/command.ts";
import { missingInput } from "../core/errors.ts";
import {
  checkFlag,
  dbUrl,
  dbUrlFlags,
  envDbUrlStdin,
  dryRunFlag,
  fileOut,
  given,
  outFlag,
  policyFlag,
  validatorFlag,
} from "../core/flags.ts";

const membershipsFlag = {
  memberships: {
    type: "string",
    description: "Membership table as <table>:tenant,user,role",
    valueHint: "table",
  },
} as const;

/**
 * The flags that shape the generated SQL; verify --introspect and migrate take
 * them too.
 */
const shapeFlags = {
  target: {
    type: "enum",
    options: ["sql", "drizzle", "prisma"],
    default: "sql",
    description: "Output form",
  },
  dialect: {
    type: "enum",
    options: ["supabase", "neon", "guc"],
    description:
      "How the database reads the subject (default rls.dialect, else supabase)",
  },
  ...policyFlag,
  ...membershipsFlag,
  rbac: {
    type: "enum",
    options: ["supabase"],
    description: "Scaffold the role tables for this provider",
  },
  "rbac-schema": {
    type: "string",
    description: "Schema for the scaffolded role tables",
    valueHint: "name",
  },
  authorize: {
    type: "enum",
    options: ["database", "jwt"],
    description: "Where roles are read",
  },
  "skip-closures": {
    type: "boolean",
    description: "Skip grants with closures instead of failing",
  },
  "inline-functions": {
    type: "boolean",
    description: "Inline helper calls into the policies",
  },
  "force-rls": {
    type: "boolean",
    description:
      "Emit FORCE ROW LEVEL SECURITY so the table owner is held to the policies",
  },
  "guc-prefix": {
    type: "string",
    description: "guc dialect: setting prefix",
    valueHint: "prefix",
  },
  "policy-per-role": {
    type: "boolean",
    description: "One policy per role instead of one per command",
  },
  "policy-name": {
    type: "string",
    description: "Policy name template",
    valueHint: "template",
  },
  "tenant-type": {
    type: "string",
    description: "Postgres type of the tenant column",
    valueHint: "type",
  },
  "custom-roles": {
    type: "boolean",
    description: "Emit the custom role tables and helpers",
  },
  capabilities: {
    type: "boolean",
    description: "Emit the link capability helpers",
  },
  fields: {
    type: "enum",
    options: ["views", "mask"],
    description: "Field security",
  },
  "revoke-columns": {
    type: "boolean",
    description: "Revoke restricted columns on the table",
  },
  "field-writes": {
    type: "boolean",
    description:
      "Refuse client writes to columns the write grants' fields leave out",
  },
  "helpers-only": {
    type: "boolean",
    description: "Write the helpers and keep the policies hand-written",
  },
  shims: {
    type: "boolean",
    description: "Wrap each rls.migrate helper under its legacy name",
  },
  schemas: {
    type: "enum",
    options: ["pg-delta", "migra", "migrations"],
    description: "Schema workflow (default supabase.schemas, else pg-delta)",
  },
  ...dbUrlFlags,
} as const;

const sqlFlag = {
  sql: {
    type: "string",
    description: "SQL file or folder to read",
    valueHint: "path",
  },
} as const;

type ShapeValues = FlagValues<typeof shapeFlags>;

const SHAPE_DEFAULTS: ShapeValues = {
  target: "sql",
  dialect: undefined,
  policy: undefined,
  memberships: undefined,
  rbac: undefined,
  "rbac-schema": undefined,
  authorize: undefined,
  "skip-closures": false,
  "inline-functions": false,
  "force-rls": false,
  "guc-prefix": undefined,
  "policy-per-role": false,
  "policy-name": undefined,
  "tenant-type": undefined,
  "custom-roles": false,
  capabilities: false,
  fields: undefined,
  "revoke-columns": false,
  "field-writes": false,
  "helpers-only": false,
  shims: false,
  schemas: undefined,
  "db-url-stdin": false,
  local: false,
  stack: undefined,
};

/**
 * Every RlsRunInput field at its "not given" value, with the shape flags
 * applied.
 */
async function rlsInput(
  ctx: CliContext,
  verb: string,
  shape: ShapeValues,
  options?: { readonly dbRequired?: boolean },
): Promise<RlsRunInput> {
  return {
    cwd: ctx.cwd,
    config: ctx.config,
    rest: [verb],
    target: shape.target,
    dialect: shape.dialect,
    out: undefined,
    from: given(shape.policy),
    sql: undefined,
    db: await dbUrl(ctx, shape, { required: options?.dbRequired === true }),
    fixtures: undefined,
    schema: undefined,
    memberships: given(shape.memberships),
    format: undefined,
    rbac: shape.rbac === "supabase",
    rbacSchema: given(shape["rbac-schema"]),
    authorize: shape.authorize,
    check: false,
    skipClosures: shape["skip-closures"],
    inlineFunctions: shape["inline-functions"],
    force: shape["force-rls"],
    gucPrefix: given(shape["guc-prefix"]),
    policyPerRole: shape["policy-per-role"],
    policyName: given(shape["policy-name"]),
    tenantType: given(shape["tenant-type"]),
    customRoles: shape["custom-roles"],
    capabilities: shape.capabilities,
    fields: shape.fields,
    revokeColumns: shape["revoke-columns"],
    fieldWrites: shape["field-writes"],
    tree: false,
    introspect: false,
    split: undefined,
    schemas: shape.schemas,
    grantsOut: undefined,
    seedsOut: undefined,
    helpersOnly: shape["helpers-only"],
    shims: shape.shims,
    write: false,
    json: ctx.json,
    io: ctx.io,
  };
}

async function runRls(input: RlsRunInput): Promise<CommandResult> {
  // Lazy: the implementation loads only when this command runs, not for --help.
  return (await import("../rls/rls.ts")).runRls(input);
}

const rlsGenerateFlags = {
  ...shapeFlags,
  ...outFlag,
  ...checkFlag,
  project: {
    type: "string",
    description:
      "Rebuild the policy from a PermDock Cloud project's pushed catalog and policy",
    valueHint: "id",
  },
  url: {
    type: "string",
    description: "With --project: Cloud API base URL",
    valueHint: "url",
  },
  split: {
    type: "string",
    description:
      "Write helpers, seeds, indexes, policies and hook as separate parts",
    valueHint: "parts",
    list: true,
    async complete(): Promise<readonly string[]> {
      // Lazy: the writer module loads only when completion asks for the parts.
      const { SPLIT_PARTS } = await import("../core/output-files.ts");
      return SPLIT_PARTS;
    },
  },
  "grants-out": {
    type: "string",
    description: "migra: file for the privileges supabase db diff drops",
    valueHint: "file",
  },
  "seeds-out": {
    type: "string",
    description: "File for the role_permissions seeds",
    valueHint: "file",
  },
  "no-seeds": {
    type: "boolean",
    description:
      "Do not write the seeds part: the project seeds role_permissions itself",
  },
  "backfill-out": {
    type: "string",
    description: "File for the rls.customRoles.from copy",
    valueHint: "file",
  },
} as const;

export function rlsGenerateFromFlags(
  ctx: CliContext,
  argv: readonly string[],
): Promise<CommandResult> {
  const parsed = parseLeaf("rls generate", argv, rlsGenerateFlags);
  // SAFETY: parseLeaf widens the flag object to Flags; the values are this command's.
  return executeRlsGenerate(
    ctx,
    parsed.flags as FlagValues<typeof rlsGenerateFlags>,
  );
}

async function executeRlsGenerate(
  ctx: CliContext,
  flags: FlagValues<typeof rlsGenerateFlags>,
): Promise<CommandResult> {
  const backfillOut = given(flags["backfill-out"]);
  return runRls({
    ...(await rlsInput(ctx, "generate", flags)),
    out: given(flags.out),
    check: flags.check,
    project: given(flags.project),
    url: given(flags.url),
    split: given(flags.split),
    grantsOut: given(flags["grants-out"]),
    seedsOut: given(flags["seeds-out"]),
    ...(flags["no-seeds"] ? { noSeeds: true } : {}),
    ...(backfillOut === undefined ? {} : { backfillOut }),
  });
}

export const importPolicies: Leaf = defineLeaf({
  flags: {
    ...sqlFlag,
    ...dbUrlFlags,
    ...envDbUrlStdin(", when --sql is not set"),
    ...outFlag,
    ...validatorFlag,
    ...membershipsFlag,
  },
  async run(ctx, { flags }) {
    const sql = given(flags.sql);
    const db = await dbUrl(ctx, flags, { required: sql === undefined });
    if (sql === undefined && db === undefined) {
      throw missingInput(
        "rls import",
        ["--sql", "--db-url-stdin"],
        "pass one, or set DATABASE_URL or SUPABASE_DB_URL",
      );
    }
    return runRls({
      ...(await rlsInput(ctx, "import", {
        ...SHAPE_DEFAULTS,
        memberships: flags.memberships,
      })),
      sql,
      db,
      out: fileOut("rls import", flags.out),
      schema: flags.validator,
    });
  },
});

export const verify: Leaf = defineLeaf({
  flags: {
    ...shapeFlags,
    ...envDbUrlStdin(", when --introspect, --tree or --shadow is set"),
    fixtures: {
      type: "string",
      description: "Fixtures file",
      valueHint: "file",
    },
    kind: {
      type: "enum",
      options: ["node", "pgtap"],
      description: "Run the fixtures in Node or write a pgTAP file",
    },
    personas: {
      type: "enum",
      options: ["roles"],
      description:
        "With --kind pgtap, write one persona per role the fixtures hold",
    },
    out: {
      type: "string",
      description:
        "With --kind pgtap, the file to write (default supabase/tests/permdock_rls.test.sql)",
      valueHint: "file",
    },
    tree: { type: "boolean", description: "Check the relationship closure" },
    introspect: {
      type: "boolean",
      description: "Compare against the live database",
    },
    shadow: {
      type: "string",
      description:
        "Load the schema directory into this empty database with pg-delta and compare PermDock's objects with the live database; stack creates one on the database's cluster",
      valueHint: "url|stack",
    },
    advisors: {
      type: "boolean",
      description: "Run the Supabase security and performance advisors",
    },
    "grant-calls": {
      type: "boolean",
      description:
        "With --advisors and --db-url-stdin, count executions per permission key from pg_stat_statements",
    },
    ignore: {
      type: "string",
      repeatable: true,
      description:
        "Accept the finding with this id for one run; rls.verify.ignore is the committed baseline",
      valueHint: "id",
    },
  },
  async run(ctx, { flags }) {
    return runRls({
      ...(await rlsInput(ctx, "verify", flags, {
        dbRequired:
          flags.introspect || flags.tree || flags.shadow !== undefined,
      })),
      out: fileOut("rls verify", flags.out),
      fixtures: given(flags.fixtures),
      format: flags.kind,
      personas: flags.personas,
      tree: flags.tree,
      introspect: flags.introspect,
      shadow: given(flags.shadow),
      advisors: flags.advisors,
      grantCalls: flags["grant-calls"],
      ignore: flags.ignore,
    });
  },
});

export const explain: Leaf = defineLeaf({
  flags: { ...shapeFlags },
  async run(ctx, { flags }) {
    return runRls(await rlsInput(ctx, "explain", flags));
  },
});

export const report: Leaf = defineLeaf({
  flags: { ...dbUrlFlags },
  async run(ctx, { flags }) {
    const db = await dbUrl(ctx, flags);
    // Lazy: the report and the pg peer load only when this command runs.
    const [
      { runRlsReport },
      { pgConnector },
      { configuredTableReads, configuredKeyHolders },
    ] = await Promise.all([
      import("../rls/report.ts"),
      import("../pg.ts"),
      import("../rls/table-reads.ts"),
    ]);
    const holders = await configuredKeyHolders(ctx.cwd, ctx.config);
    return runRlsReport({
      cwd: ctx.cwd,
      config: ctx.config,
      tableReads: await configuredTableReads(ctx.cwd, ctx.config),
      ...(holders === undefined ? {} : { keyHolders: holders }),
      ...(db === undefined
        ? {}
        : { db, connect: pgConnector("permdock rls report", ctx.cwd) }),
    });
  },
});

export const measure: Leaf = defineLeaf({
  flags: {
    ...dbUrlFlags,
    ...envDbUrlStdin(),
    as: {
      type: "string",
      description: "Auth user id to run requests as; a comma separates several",
      valueHint: "user",
    },
    tenant: {
      type: "string",
      description: "Measure one tenant instead of each tenant of the user",
      valueHint: "id",
    },
    requests: {
      type: "string",
      description: "Requests per user",
      valueHint: "count",
    },
    tables: {
      type: "string",
      description: "Tables of rls.tableReads one request reads",
      valueHint: "count",
    },
  },
  async run(ctx, { flags }) {
    const users = (given(flags.as) ?? "")
      .split(",")
      .map((user) => user.trim())
      .filter((user) => user !== "");
    if (users.length === 0) {
      throw missingInput("rls measure", ["--as"], "the auth user id to run as");
    }
    const db = await dbUrl(ctx, flags, { required: true });
    if (db === undefined) {
      throw missingInput(
        "rls measure",
        ["--db-url-stdin", "--local"],
        "the database to run requests against",
      );
    }
    const tenant = given(flags.tenant);
    // Lazy: the measurement and the pg peer load only when this command runs.
    const [
      { runRlsMeasure, DEFAULT_REQUESTS, DEFAULT_TABLES },
      { pgConnector },
      { positiveInteger },
    ] = await Promise.all([
      import("../rls/measure.ts"),
      import("../pg.ts"),
      import("../supabase-hook/memberships.ts"),
    ]);
    return runRlsMeasure({
      cwd: ctx.cwd,
      config: ctx.config,
      db,
      connect: pgConnector("permdock rls measure", ctx.cwd),
      users,
      ...(tenant === undefined ? {} : { tenant }),
      requests: positiveInteger(
        given(flags.requests) ?? DEFAULT_REQUESTS,
        "--requests",
      ),
      tables: positiveInteger(
        given(flags.tables) ?? DEFAULT_TABLES,
        "--tables",
      ),
    });
  },
});

export const migrate: Leaf = defineLeaf({
  flags: {
    ...shapeFlags,
    ...sqlFlag,
    ...dryRunFlag,
    force: {
      type: "boolean",
      description: "Rewrite files with uncommitted changes too",
    },
    "retire-out": {
      type: "string",
      description:
        "File dropping the rls.migrate.tables once nothing reads them",
      valueHint: "file",
    },
    "rewrite-shape": {
      type: "boolean",
      description:
        "Rewrite col in (select helper()) to col = any(array(select helper())) where an index leads with col",
    },
    out: {
      type: "string",
      description:
        "With --rewrite-shape, a new migration of alter policy statements; the files under --sql stay as written",
      valueHint: "file",
    },
  },
  async run(ctx, { flags }) {
    const sql = given(flags.sql);
    if (sql === undefined) {
      throw missingInput(
        "rls migrate",
        ["--sql"],
        "the folder of SQL files to rewrite",
      );
    }
    if (flags["rewrite-shape"]) {
      // Lazy: the rewrite and the WASM parser load only for this flag.
      const { runRewriteShape } = await import("../rls/rewrite-shape.ts");
      const out = fileOut("rls migrate", flags.out);
      return runRewriteShape({
        cwd: ctx.cwd,
        sql,
        schema: ctx.config.rls?.schema ?? "permdock",
        write: !flags["dry-run"],
        force: flags.force,
        json: ctx.json,
        ...(out === undefined ? {} : { out }),
      });
    }
    const retireOut = given(flags["retire-out"]);
    return runRls({
      ...(await rlsInput(ctx, "migrate", flags)),
      sql,
      write: !flags["dry-run"],
      forceRewrite: flags.force,
      ...(retireOut === undefined ? {} : { retireOut }),
    });
  },
});

export const check: Leaf = defineLeaf({
  flags: {
    sql: {
      type: "string",
      repeatable: true,
      description:
        "SQL file or folder to read (default doctor.migrations, else the migration and schema folders)",
      valueHint: "path",
    },
    ...dbUrlFlags,
  },
  async run(ctx, { flags }) {
    // Only --db-url-stdin or --local connects; DATABASE_URL alone does not.
    const db = await dbUrl(ctx, flags);
    // Lazy: the rules, the WASM parser and the pg peer load only when this command runs.
    const [{ runRlsCheck }, { pgConnector }] = await Promise.all([
      import("../rls/check.ts"),
      import("../pg.ts"),
    ]);
    return runRlsCheck({
      cwd: ctx.cwd,
      config: ctx.config,
      sql: flags.sql ?? [],
      json: ctx.json,
      ...(db === undefined
        ? {}
        : { db, connect: pgConnector("permdock rls check", ctx.cwd) }),
    });
  },
});
