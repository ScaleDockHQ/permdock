import { readFileSync } from "node:fs";

import type { ExitCode } from "../core/errors.ts";
import type { CommandResult } from "../core/result.ts";
import type { PermDockConfig } from "../types.ts";
import type { RlsFinding, VerifyIgnore } from "./verify-findings.ts";

import { isRecord } from "../../core/compact.ts";
import { describeError, exitCodeOfError } from "../core/errors.ts";
import { rel, sqlFiles } from "../files.ts";
import { openPgPool } from "../pg.ts";
import { importFromApp } from "../shared/app-peer.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import { supabaseConfig } from "../supabase-config.ts";
import { resolveSchemas } from "../supabase-schemas.ts";
import { rlsFinding, verifyResult } from "./verify-findings.ts";

const PG_DELTA = "@supabase/pg-delta";
const SUPABASE_LITE = "@supabase/lite";
const COMMAND = "permdock rls verify --shadow";
const SQLITE_DRIVERS = new Set(["sqlite", "sqlite-postgres"]);

/** The part of pg-delta's `StableId` this check reads. */
export type ShadowId = {
  readonly kind: string;
  readonly schema?: string | null;
  readonly table?: string;
  readonly name?: string;
  readonly args?: readonly string[];
  readonly target?: ShadowId;
  readonly grantee?: string;
};

/** pg-delta's `Delta`: `from` is the database, `to` the schema files. */
export type ShadowDelta =
  | {
      readonly verb: "add" | "remove";
      readonly fact: { readonly id: ShadowId };
    }
  | {
      readonly verb: "set";
      readonly id: ShadowId;
      readonly attr: string;
      readonly from: unknown;
      readonly to: unknown;
    }
  | { readonly verb: "link" | "unlink" };

type ShadowDiagnostic = {
  readonly code: string;
  readonly severity: "error" | "warning" | "info";
  readonly message: string;
};

type ShadowPool = { readonly end: () => Promise<void> };

/** The part of `@supabase/pg-delta` this check calls, as of 1.0.0-alpha.62. */
export type ShadowPgDelta = {
  readonly planSchemaFiles: (
    target: ShadowPool,
    shadow: ShadowPool,
    files: { readonly name: string; readonly sql: string }[],
    options: Record<string, unknown>,
  ) => Promise<{
    readonly plan: { readonly deltas: readonly ShadowDelta[] };
    readonly loadDiagnostics: readonly ShadowDiagnostic[];
    readonly targetDiagnostics: readonly ShadowDiagnostic[];
    readonly driftDiagnostics: readonly ShadowDiagnostic[];
  }>;
  readonly provisionCoLocatedShadow: (
    url: string,
  ) => Promise<{ readonly url: string; readonly cleanup: () => Promise<void> }>;
  readonly encodeId: (id: ShadowId) => string;
  readonly isBlockingDiagnostic: (
    diagnostic: ShadowDiagnostic,
    options: { readonly strictCoverage: boolean },
  ) => boolean;
  readonly supabaseProfile: unknown;
  readonly rawProfile: unknown;
};

const FUNCTIONS = [
  "planSchemaFiles",
  "provisionCoLocatedShadow",
  "encodeId",
  "isBlockingDiagnostic",
] as const;

/** The pg-delta release that first exports every name in `FUNCTIONS`. */
const PG_DELTA_FLOOR = "1.0.0-alpha.62";

function isPgDelta(value: unknown): value is ShadowPgDelta {
  return (
    isRecord(value) &&
    FUNCTIONS.every((name) => typeof value[name] === "function")
  );
}

/**
 * The installed pg-delta, `outdated` when the copy lacks a name this check
 * calls, or undefined when neither the app nor better-supabase resolves it.
 * better-supabase 0.87.0 to 0.97.x pins 1.0.0-alpha.61, which has no
 * `isBlockingDiagnostic`.
 */
async function loadPgDelta(
  cwd: string,
): Promise<ShadowPgDelta | "outdated" | undefined> {
  const loaded = await importFromApp(cwd, PG_DELTA);
  if (loaded === undefined) {
    return undefined;
  }
  return isPgDelta(loaded) ? loaded : "outdated";
}

export type VerifyShadowInput = {
  readonly cwd: string;
  readonly config: PermDockConfig;
  /** The live database. */
  readonly db: string;
  /** An empty database's URL, or `stack` for one on the database's cluster. */
  readonly shadow: string;
  /** The schema PermDock's helpers live in. */
  readonly schema: string;
  /** The policies `generate` writes, tables as `schema.table`. */
  readonly policies: readonly {
    readonly table: string;
    readonly name: string;
  }[];
  readonly ignore: readonly VerifyIgnore[];
  readonly loadDelta?: () => Promise<ShadowPgDelta | "outdated" | undefined>;
  readonly openPool?: (url: string) => Promise<ShadowPool>;
};

/** Whether `id` is an object `generate` writes, or a grant or comment on one. */
function ownedBy(input: VerifyShadowInput): (id: ShadowId) => boolean {
  const policies = new Set(
    input.policies.map((policy) => `${policy.table}\u0000${policy.name}`),
  );
  const owned = (id: ShadowId): boolean => {
    if (id.target !== undefined) {
      return owned(id.target);
    }
    if (id.kind === "schema") {
      return id.name === input.schema;
    }
    if (id.schema === input.schema) {
      return true;
    }
    if (id.kind === "policy") {
      return policies.has(
        `${id.schema ?? "public"}.${id.table ?? ""}\u0000${id.name ?? ""}`,
      );
    }
    return (
      (id.kind === "function" || id.kind === "procedure") &&
      id.name?.startsWith("bsb_access_") === true
    );
  };
  return owned;
}

/** The finding's table part: the table a policy is on, else the schema. */
function ownerOf(id: ShadowId): string {
  if (id.target !== undefined) {
    return ownerOf(id.target);
  }
  if (id.table !== undefined) {
    return `${id.schema ?? "public"}.${id.table}`;
  }
  return id.schema ?? id.name ?? id.kind;
}

const SHOWN = 200;

function shown(value: unknown): string {
  const text = JSON.stringify(value) ?? String(value);
  return text.length > SHOWN ? `${text.slice(0, SHOWN)}…` : text;
}

function findingOf(
  delta: ShadowDelta,
  encode: (id: ShadowId) => string,
): RlsFinding | undefined {
  switch (delta.verb) {
    case "add": {
      const key = encode(delta.fact.id);
      return rlsFinding(
        "shadow-missing",
        ownerOf(delta.fact.id),
        key,
        `${key} is in the schema files and not in the database`,
      );
    }
    case "remove": {
      const key = encode(delta.fact.id);
      return rlsFinding(
        "shadow-extra",
        ownerOf(delta.fact.id),
        key,
        `${key} is in the database and not in the schema files`,
      );
    }
    case "set": {
      const key = encode(delta.id);
      return rlsFinding(
        "shadow-differs",
        ownerOf(delta.id),
        `${key}#${delta.attr}`,
        `${key}: ${delta.attr} is ${shown(delta.from)} in the database and ${shown(delta.to)} in the schema files`,
      );
    }
    case "link":
    case "unlink":
      return undefined;
    default: {
      const never: never = delta;
      return never;
    }
  }
}

function subjectOf(delta: ShadowDelta): ShadowId | undefined {
  switch (delta.verb) {
    case "add":
    case "remove":
      return delta.fact.id;
    case "set":
      return delta.id;
    case "link":
    case "unlink":
      return undefined;
    default: {
      const never: never = delta;
      return never;
    }
  }
}

async function planned(
  delta: ShadowPgDelta,
  input: VerifyShadowInput,
  files: { readonly name: string; readonly sql: string }[],
): Promise<CommandResult> {
  const open =
    input.openPool ?? ((url: string) => openPgPool(url, COMMAND, input.cwd));
  const stack =
    input.shadow === "stack"
      ? await delta.provisionCoLocatedShadow(input.db)
      : undefined;
  const pools: ShadowPool[] = [];
  try {
    const target = await open(input.db);
    pools.push(target);
    const shadow = await open(stack?.url ?? input.shadow);
    pools.push(shadow);
    const dialect = input.config.rls?.dialect ?? "supabase";
    const result = await delta.planSchemaFiles(target, shadow, files, {
      profile:
        dialect === "supabase" ? delta.supabaseProfile : delta.rawProfile,
      ...(stack === undefined ? {} : { seedAssumedSchemas: true }),
    });
    const diagnostics = [
      ...result.loadDiagnostics,
      ...result.targetDiagnostics,
      ...result.driftDiagnostics,
    ];
    const blocking = diagnostics.filter((item) =>
      delta.isBlockingDiagnostic(item, { strictCoverage: false }),
    );
    if (blocking.length > 0) {
      return {
        code: 2,
        output: [
          "PermDock CLI: rls verify --shadow could not load the schema files into the shadow:",
          ...blocking.map((item) => `  ${item.code}: ${item.message}`),
        ].join("\n"),
      };
    }
    const owned = ownedBy(input);
    const findings = result.plan.deltas.flatMap((item) => {
      const subject = subjectOf(item);
      const finding =
        subject !== undefined && owned(subject)
          ? findingOf(item, delta.encodeId)
          : undefined;
      return finding === undefined ? [] : [finding];
    });
    return verifyResult({
      findings,
      ignore: input.ignore,
      summary: `loaded ${String(files.length)} schema file(s) into the shadow: PermDock's policies, functions and grants match the database`,
    });
  } finally {
    await Promise.all(pools.map((pool) => pool.end()));
    await stack?.cleanup();
  }
}

/**
 * `rls verify --shadow`: loads the declarative schema directory into a shadow
 * with pg-delta, plans from the live database to it, and reports each change to
 * an object `generate` writes. Both sides are Postgres's own reading of the
 * SQL, so a policy expression or function body compares as Postgres stores it.
 */
export async function verifyShadow(
  input: VerifyShadowInput,
): Promise<CommandResult> {
  const schemas = resolveSchemas(input.cwd, input.config);
  if (schemas.mode !== "pg-delta") {
    return {
      code: 2,
      output: `PermDock CLI: rls verify --shadow loads the pg-delta schema directory; supabase.schemas is ${schemas.mode}`,
    };
  }
  const delta = await (input.loadDelta ?? (() => loadPgDelta(input.cwd)))();
  if (delta === undefined) {
    return {
      code: 2,
      output: `PermDock CLI: rls verify --shadow needs ${PG_DELTA}; install better-supabase, which installs it, or add ${PG_DELTA} as a dev dependency`,
    };
  }
  if (delta === "outdated") {
    return {
      code: 2,
      output: `PermDock CLI: rls verify --shadow needs ${PG_DELTA} ${PG_DELTA_FLOOR} or later, and the installed copy is older; upgrade better-supabase to 0.98.0 or later, which installs it, or add ${PG_DELTA}@${PG_DELTA_FLOOR} as a dev dependency`,
    };
  }
  const files = sqlFiles(input.cwd, [schemas.schemaDir]).map((file) => ({
    name: rel(input.cwd, file),
    sql: readFileSync(file, "utf8"),
  }));
  try {
    return await planned(delta, input, files);
  } catch (cause) {
    return { code: exitCodeOfError(cause), output: describeError(cause) };
  }
}

export type ShadowSqlFile = { readonly name: string; readonly sql: string };

export type RehearseFixtureOutcome = {
  readonly ok: boolean;
  readonly failures?: readonly string[];
};

export type RehearseShadowInput = {
  readonly cwd: string;
  readonly config: PermDockConfig;
  /** Cluster URL used to provision disposable databases. */
  readonly db: string;
  /** The schema PermDock's helpers live in. */
  readonly schema: string;
  /** The policies `generate` writes, tables as `schema.table`. */
  readonly policies: readonly {
    readonly table: string;
    readonly name: string;
  }[];
  readonly ignore: readonly VerifyIgnore[];
  /** Proposed schema files; defaults to reading the pg-delta schema directory. */
  readonly files?: readonly ShadowSqlFile[];
  readonly loadDelta?: () => Promise<ShadowPgDelta | "outdated" | undefined>;
  readonly openPool?: (url: string) => Promise<ShadowPool>;
  readonly provisionDisposable?: (
    baseUrl: string,
    label: "rehearsal" | "load-shadow" | "second-diff",
  ) => Promise<{ readonly url: string; readonly cleanup: () => Promise<void> }>;
  /** Applies the proposed schema to the disposable rehearsal database. */
  readonly applySchema?: (
    pool: ShadowPool,
    files: readonly ShadowSqlFile[],
    plan: { readonly deltas: readonly ShadowDelta[] },
  ) => Promise<void>;
  /** Exercises fixtures against the rehearsed disposable database. */
  readonly runFixtures?: (pool: ShadowPool) => Promise<RehearseFixtureOutcome>;
};

export type RehearseShadowResult = {
  readonly ok: boolean;
  readonly code: ExitCode;
  readonly loadedFiles: number;
  readonly fixtureFailures: readonly string[];
  readonly secondDiffFindings: readonly RlsFinding[];
  readonly output: string;
};

function ownedFindingsOf(
  delta: ShadowPgDelta,
  input: Pick<VerifyShadowInput, "schema" | "policies">,
  deltas: readonly ShadowDelta[],
): readonly RlsFinding[] {
  const owned = ownedBy({
    ...input,
    cwd: "",
    config: {},
    db: "",
    shadow: "",
    ignore: [],
  });
  return deltas.flatMap((item) => {
    const subject = subjectOf(item);
    const finding =
      subject !== undefined && owned(subject)
        ? findingOf(item, delta.encodeId)
        : undefined;
    return finding === undefined ? [] : [finding];
  });
}

function blockingOf(
  delta: ShadowPgDelta,
  result: {
    readonly loadDiagnostics: readonly ShadowDiagnostic[];
    readonly targetDiagnostics: readonly ShadowDiagnostic[];
    readonly driftDiagnostics: readonly ShadowDiagnostic[];
  },
): readonly ShadowDiagnostic[] {
  return [
    ...result.loadDiagnostics,
    ...result.targetDiagnostics,
    ...result.driftDiagnostics,
  ].filter((item) =>
    delta.isBlockingDiagnostic(item, { strictCoverage: false }),
  );
}

/**
 * Opt-in disposable local rehearsal: provisions a fresh database, loads the
 * proposed schema into it, exercises fixtures, and runs a second pg-delta diff
 * to verify convergence (the second diff's owned deltas must be empty).
 */
export async function rehearseShadow(
  input: RehearseShadowInput,
): Promise<RehearseShadowResult> {
  let files: readonly ShadowSqlFile[];
  if (input.files === undefined) {
    const schemas = resolveSchemas(input.cwd, input.config);
    if (schemas.mode !== "pg-delta") {
      return {
        ok: false,
        code: 2,
        loadedFiles: 0,
        fixtureFailures: [],
        secondDiffFindings: [],
        output: `PermDock CLI: shadow rehearsal needs the pg-delta schema directory; supabase.schemas is ${schemas.mode}`,
      };
    }
    files = sqlFiles(input.cwd, [schemas.schemaDir]).map((file) => ({
      name: rel(input.cwd, file),
      sql: readFileSync(file, "utf8"),
    }));
  } else {
    files = input.files;
  }
  const delta = await (input.loadDelta ?? (() => loadPgDelta(input.cwd)))();
  if (delta === undefined) {
    return {
      ok: false,
      code: 2,
      loadedFiles: 0,
      fixtureFailures: [],
      secondDiffFindings: [],
      output: `PermDock CLI: shadow rehearsal needs ${PG_DELTA}; install better-supabase or add ${PG_DELTA} as a dev dependency`,
    };
  }
  if (delta === "outdated") {
    return {
      ok: false,
      code: 2,
      loadedFiles: 0,
      fixtureFailures: [],
      secondDiffFindings: [],
      output: `PermDock CLI: shadow rehearsal needs ${PG_DELTA} ${PG_DELTA_FLOOR} or later`,
    };
  }

  const open =
    input.openPool ??
    ((url: string) =>
      openPgPool(url, "permdock rls verify --rehearse", input.cwd));
  const provision =
    input.provisionDisposable ??
    ((baseUrl: string) => delta.provisionCoLocatedShadow(baseUrl));
  const dialect = input.config.rls?.dialect ?? "supabase";
  const planOptions = {
    profile: dialect === "supabase" ? delta.supabaseProfile : delta.rawProfile,
    seedAssumedSchemas: true,
  };

  const cleanups: (() => Promise<void>)[] = [];
  const pools: ShadowPool[] = [];
  try {
    const rehearsalDb = await provision(input.db, "rehearsal");
    cleanups.push(rehearsalDb.cleanup);
    const loadShadowDb = await provision(input.db, "load-shadow");
    cleanups.push(loadShadowDb.cleanup);

    const rehearsalPool = await open(rehearsalDb.url);
    pools.push(rehearsalPool);
    const loadShadowPool = await open(loadShadowDb.url);
    pools.push(loadShadowPool);

    const initial = await delta.planSchemaFiles(
      rehearsalPool,
      loadShadowPool,
      [...files],
      planOptions,
    );
    const initialBlocking = blockingOf(delta, initial);
    if (initialBlocking.length > 0) {
      return {
        ok: false,
        code: 2,
        loadedFiles: 0,
        fixtureFailures: [],
        secondDiffFindings: [],
        output: [
          "PermDock CLI: shadow rehearsal could not load the proposed schema:",
          ...initialBlocking.map((item) => `  ${item.code}: ${item.message}`),
        ].join("\n"),
      };
    }

    if (input.applySchema !== undefined) {
      await input.applySchema(rehearsalPool, files, initial.plan);
    }

    const fixtureFailures: string[] = [];
    if (input.runFixtures !== undefined) {
      const outcome = await input.runFixtures(rehearsalPool);
      if (!outcome.ok) {
        fixtureFailures.push(
          ...(outcome.failures && outcome.failures.length > 0
            ? outcome.failures
            : ["fixture runner returned ok: false"]),
        );
      }
    }

    const secondShadowDb = await provision(input.db, "second-diff");
    cleanups.push(secondShadowDb.cleanup);
    const secondShadowPool = await open(secondShadowDb.url);
    pools.push(secondShadowPool);

    const second = await delta.planSchemaFiles(
      rehearsalPool,
      secondShadowPool,
      [...files],
      planOptions,
    );
    const secondBlocking = blockingOf(delta, second);
    if (secondBlocking.length > 0) {
      return {
        ok: false,
        code: 2,
        loadedFiles: files.length,
        fixtureFailures,
        secondDiffFindings: [],
        output: [
          "PermDock CLI: shadow rehearsal second diff hit blocking diagnostics:",
          ...secondBlocking.map((item) => `  ${item.code}: ${item.message}`),
        ].join("\n"),
      };
    }

    const rawSecondFindings = ownedFindingsOf(delta, input, second.plan.deltas);
    const verified = verifyResult({
      findings: rawSecondFindings,
      ignore: input.ignore,
      summary: `rehearsed ${String(files.length)} schema file(s): fixtures passed and the second diff is empty`,
    });
    const secondDiffFindings = verified.code === 0 ? [] : rawSecondFindings;

    if (fixtureFailures.length === 0 && secondDiffFindings.length === 0) {
      return {
        ok: true,
        code: 0,
        loadedFiles: files.length,
        fixtureFailures: [],
        secondDiffFindings: [],
        output: verified.output,
      };
    }

    const lines = [
      `PermDock CLI: shadow rehearsal failed (${String(fixtureFailures.length)} fixture failure(s), ${String(secondDiffFindings.length)} second-diff finding(s)):`,
      ...fixtureFailures.map((failure) => `  fixture: ${failure}`),
      ...secondDiffFindings.map(
        (finding) => `  second-diff: ${finding.message}`,
      ),
    ];
    return {
      ok: false,
      code: 1,
      loadedFiles: files.length,
      fixtureFailures,
      secondDiffFindings,
      output: lines.join("\n"),
    };
  } catch (cause) {
    return {
      ok: false,
      code: exitCodeOfError(cause),
      loadedFiles: 0,
      fixtureFailures: [],
      secondDiffFindings: [],
      output: describeError(cause),
    };
  } finally {
    await Promise.all(pools.map((pool) => pool.end()));
    for (const cleanup of cleanups.toReversed()) {
      await cleanup();
    }
  }
}

export type PgliteSmokeRunner = {
  readonly exec: (sql: string) => Promise<void>;
  readonly query?: (
    sql: string,
  ) => Promise<{ readonly rows: readonly Record<string, unknown>[] }>;
  readonly close: () => Promise<void>;
};

export type SupabaseLiteModule = {
  readonly createPglite?: () => Promise<PgliteSmokeRunner> | PgliteSmokeRunner;
  readonly startPglite?: () => Promise<PgliteSmokeRunner> | PgliteSmokeRunner;
};

export type PgliteSmokeQuery = {
  readonly name: string;
  readonly sql: string;
  readonly assert?: (rows: readonly Record<string, unknown>[]) => boolean;
};

export type PgliteSmokeInput = {
  readonly cwd: string;
  readonly config: PermDockConfig;
  /** Overrides `[db] driver` from Supabase config. */
  readonly driver?: string;
  /**
   * Proposed SQL files; defaults to reading the project's schema/migration SQL
   * files.
   */
  readonly files?: readonly ShadowSqlFile[];
  /** Optional smoke queries to run after loading the SQL files. */
  readonly queries?: readonly PgliteSmokeQuery[];
  /** Optional injected `@supabase/lite` module loader. */
  readonly loadLite?: () => Promise<SupabaseLiteModule | undefined>;
};

export type PgliteSmokeResult = {
  readonly ok: boolean;
  readonly status: "passed" | "failed" | "skipped" | "unsupported";
  readonly executedFiles: number;
  readonly unsupportedFeatures: readonly string[];
  readonly failures: readonly string[];
  readonly output: string;
};

const PGLITE_UNSUPPORTED_PATTERNS: readonly (readonly [string, RegExp])[] = [
  ["pg_cron", /\b(?:pg_cron|cron\.schedule)\b/iu],
  ["pg_net", /\b(?:pg_net|net\.http_[a-z_]+)\b/iu],
  ["supabase_vault", /\b(?:supabase_vault|pgsodium|vault\.secrets)\b/iu],
  ["dblink", /\bdblink\b/iu],
  ["postgres_fdw", /\bpostgres_fdw\b/iu],
  ["pg_graphql", /\bpg_graphql\b/iu],
  ["supautils", /\bsupautils\b/iu],
  ["supabase_realtime_publication", /\bpublication\s+supabase_realtime\b/iu],
  ["event_trigger", /\bcreate\s+event\s+trigger\b/iu],
  ["hosted_auth_admin", /\bsupabase_auth_admin\b/iu],
];

/**
 * Identifies Supabase platform features in SQL that PGlite cannot emulate, so
 * smoke-test callers know what requires a full Postgres stack.
 */
export function detectPgliteUnsupportedFeatures(
  files: readonly ShadowSqlFile[],
): readonly string[] {
  const found = new Set<string>();
  for (const file of files) {
    for (const [feature, pattern] of PGLITE_UNSUPPORTED_PATTERNS) {
      if (pattern.test(file.sql)) {
        found.add(feature);
      }
    }
  }
  return [...found].toSorted();
}

function isSupabaseLiteModule(value: unknown): value is SupabaseLiteModule {
  return (
    isRecord(value) &&
    (typeof value["createPglite"] === "function" ||
      typeof value["startPglite"] === "function")
  );
}

async function defaultLoadLite(
  cwd: string,
): Promise<SupabaseLiteModule | undefined> {
  const loaded = await importFromApp(cwd, SUPABASE_LITE);
  return isSupabaseLiteModule(loaded) ? loaded : undefined;
}

/**
 * Opt-in smaller PGlite smoke test through optional `@supabase/lite`. Clearly
 * identifies unsupported platform features and refuses SQLite drivers so SQLite
 * is never treated as an RLS target.
 */
export async function smokeTestPglite(
  input: PgliteSmokeInput,
): Promise<PgliteSmokeResult> {
  const driver = input.driver ?? supabaseConfig(input.cwd).driver;
  if (driver !== undefined && SQLITE_DRIVERS.has(driver)) {
    return {
      ok: false,
      status: "unsupported",
      executedFiles: 0,
      unsupportedFeatures: [`sqlite-driver:${driver}`],
      failures: [],
      output: `PermDock CLI: PGlite smoke test refused: [db] driver is "${driver}"; SQLite has no Postgres functions or row level security and is never an RLS target`,
    };
  }

  const files =
    input.files ??
    (() => {
      const schemas = resolveSchemas(input.cwd, input.config);
      const roots =
        schemas.mode === "pg-delta" ? [schemas.schemaDir] : [...MIGRATION_DIRS];
      return sqlFiles(input.cwd, roots).map((file) => ({
        name: rel(input.cwd, file),
        sql: readFileSync(file, "utf8"),
      }));
    })();

  const unsupportedFeatures = detectPgliteUnsupportedFeatures(files);
  const lite = await (input.loadLite ?? (() => defaultLoadLite(input.cwd)))();
  if (lite === undefined) {
    return {
      ok: false,
      status: "skipped",
      executedFiles: 0,
      unsupportedFeatures,
      failures: [],
      output: `PermDock CLI: PGlite smoke test skipped: ${SUPABASE_LITE} is not installed (install ${SUPABASE_LITE} as a dev dependency to run the PGlite smoke test)`,
    };
  }

  const factory = lite.createPglite ?? lite.startPglite;
  if (factory === undefined) {
    return {
      ok: false,
      status: "skipped",
      executedFiles: 0,
      unsupportedFeatures,
      failures: [],
      output: `PermDock CLI: PGlite smoke test skipped: ${SUPABASE_LITE} exports no PGlite runner`,
    };
  }

  const runner = await factory();
  const failures: string[] = [];
  let executedFiles = 0;
  try {
    for (const file of files) {
      try {
        await runner.exec(file.sql);
        executedFiles += 1;
      } catch (cause) {
        failures.push(`${file.name}: ${describeError(cause)}`);
      }
    }
    for (const check of input.queries ?? []) {
      if (runner.query === undefined) {
        failures.push(`${check.name}: PGlite runner does not expose query()`);
        continue;
      }
      try {
        const result = await runner.query(check.sql);
        if (check.assert !== undefined && !check.assert(result.rows)) {
          failures.push(`${check.name}: assertion failed`);
        }
      } catch (cause) {
        failures.push(`${check.name}: ${describeError(cause)}`);
      }
    }
  } finally {
    await runner.close();
  }

  const note =
    unsupportedFeatures.length === 0
      ? ""
      : ` (unsupported platform features detected: ${unsupportedFeatures.join(", ")})`;
  if (failures.length === 0) {
    return {
      ok: true,
      status: "passed",
      executedFiles,
      unsupportedFeatures,
      failures: [],
      output: `PGlite smoke test passed on ${String(executedFiles)} file(s)${note}`,
    };
  }
  return {
    ok: false,
    status: "failed",
    executedFiles,
    unsupportedFeatures,
    failures,
    output: [
      `PermDock CLI: PGlite smoke test failed with ${String(failures.length)} error(s)${note}:`,
      ...failures.map((item) => `  ${item}`),
    ].join("\n"),
  };
}
