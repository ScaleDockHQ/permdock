import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";

import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";
import type { FactsKind } from "../sql/memo.ts";

import { isRecord } from "../../core/compact.ts";
import { rel, sqlFiles } from "../files.ts";
import { importFromApp, resolveFromApp } from "../shared/app-peer.ts";
import { filesOf } from "../shared/doctor-files.ts";
import { SqlSyntaxError, parseSqlFile } from "../sql/ast.ts";
import { cachedFacts, sha256 } from "../sql/memo.ts";
import { resolveSchemas } from "../supabase-schemas.ts";
import { tableOf } from "./perf-sql.ts";
import { underBetterSupabaseDoctor } from "./policy-count.ts";

const PG_TOPO = "@supabase/pg-topo";

type TopoRef = {
  readonly kind: string;
  readonly schema?: string;
  readonly name: string;
  readonly signature?: string;
};

type TopoStatementId = {
  readonly filePath: string;
  readonly statementIndex: number;
};

type TopoDiagnostic = {
  readonly code: string;
  readonly message: string;
  readonly statementId?: TopoStatementId;
  readonly objectRefs?: readonly TopoRef[];
  readonly details?: Readonly<Record<string, unknown>>;
};

type TopoNode = {
  readonly id: TopoStatementId;
  readonly sql: string;
  readonly provides: readonly TopoRef[];
};

type TopoResult = {
  readonly ordered: readonly TopoNode[];
  readonly diagnostics: readonly TopoDiagnostic[];
};

type PgTopo = {
  readonly analyzeAndSort: (sql: string[]) => Promise<TopoResult>;
};

function isPgTopo(value: unknown): value is PgTopo {
  return isRecord(value) && typeof value["analyzeAndSort"] === "function";
}

/**
 * The installed version, read from the nearest `package.json` above the entry:
 * pg-topo does not export `./package.json` (supabase/pg-toolbelt#691). The
 * entry path stands in when none names the package.
 */
function topoVersion(entry: string): string {
  let dir = dirname(entry);
  for (;;) {
    try {
      const manifest: unknown = JSON.parse(
        readFileSync(join(dir, "package.json"), "utf8"),
      );
      if (
        isRecord(manifest) &&
        manifest["name"] === PG_TOPO &&
        typeof manifest["version"] === "string"
      ) {
        return manifest["version"];
      }
    } catch {
      // No package.json here: keep looking upward.
    }
    const parent = dirname(dir);
    if (parent === dir) {
      return entry;
    }
    dir = parent;
  }
}

async function loadPgTopo(
  cwd: string,
): Promise<{ readonly topo: PgTopo; readonly version: string } | undefined> {
  const entry = resolveFromApp(cwd, PG_TOPO);
  if (entry === undefined) {
    return undefined;
  }
  const loaded = await importFromApp(cwd, PG_TOPO);
  return isPgTopo(loaded)
    ? { topo: loaded, version: topoVersion(entry) }
    : undefined;
}

function refKey(ref: TopoRef): string {
  return `${ref.kind}:${ref.schema ?? ""}:${ref.name}:${ref.signature ?? ""}`;
}

/**
 * `<input:3>` is the fourth SQL text passed to `analyzeAndSort`. Workaround for
 * supabase/pg-toolbelt#599: remove once `analyzeAndSort` takes named inputs and
 * reports them in `statementId.filePath`.
 */
function fileOf(files: readonly string[], filePath: string): string {
  const index = /^<input:(\d+)>$/u.exec(filePath)?.[1];
  return index === undefined ? filePath : (files[Number(index)] ?? filePath);
}

/**
 * Whether `sql` is `create schema if not exists`. Producers that all are can
 * run in any order; next to a plain `create schema` one may run first and make
 * it fail.
 */
async function repeatable(sql: string): Promise<boolean> {
  try {
    const [node] = await parseSqlFile(sql);
    return (
      node?.kind === "CreateSchemaStmt" && node.node["if_not_exists"] === true
    );
  } catch (error) {
    if (error instanceof SqlSyntaxError) {
      return false;
    }
    throw error;
  }
}

function configTables(input: DoctorInput): ReadonlySet<string> {
  return new Set(
    Object.entries(input.config.rls?.tables ?? {}).flatMap(
      ([resource, entry]) => {
        const table = tableOf(resource, entry);
        return table === undefined ? [] : [table];
      },
    ),
  );
}

/**
 * What PD125 keeps of one `analyzeAndSort` result: the diagnostics it reports
 * on, and for each object two statements create, the statements' inputs and
 * whether each is a repeatable `create schema if not exists`.
 */
type TopoFacts = {
  readonly diagnostics: readonly TopoDiagnostic[];
  readonly producers: Readonly<
    Record<
      string,
      readonly { readonly filePath: string; readonly repeatable: boolean }[]
    >
  >;
};

const REPORTED: ReadonlySet<string> = new Set([
  "CYCLE_DETECTED",
  "DUPLICATE_PRODUCER",
  "UNRESOLVED_DEPENDENCY",
]);

/** A duplicate PD125 reports: not a dependency, and naming the object. */
function duplicateRef(diagnostic: TopoDiagnostic): TopoRef | undefined {
  const ref = diagnostic.objectRefs?.[0];
  return diagnostic.code === "DUPLICATE_PRODUCER" &&
    diagnostic.details?.["requiredObjectKey"] === undefined
    ? ref
    : undefined;
}

async function topoFacts(result: TopoResult): Promise<TopoFacts> {
  const diagnostics = result.diagnostics.filter((diagnostic) =>
    REPORTED.has(diagnostic.code),
  );
  const producers: Record<
    string,
    { readonly filePath: string; readonly repeatable: boolean }[]
  > = {};
  for (const diagnostic of diagnostics) {
    const ref = duplicateRef(diagnostic);
    if (ref === undefined || Object.hasOwn(producers, refKey(ref))) {
      continue;
    }
    const key = refKey(ref);
    const list: { readonly filePath: string; readonly repeatable: boolean }[] =
      [];
    for (const node of result.ordered) {
      if (node.provides.some((provided) => refKey(provided) === key)) {
        list.push({
          filePath: node.id.filePath,
          repeatable: await repeatable(node.sql),
        });
      }
    }
    producers[key] = list;
  }
  return { diagnostics, producers };
}

function isTopoFacts(value: unknown): value is TopoFacts {
  return (
    isRecord(value) &&
    Array.isArray(value["diagnostics"]) &&
    value["diagnostics"].every(
      (item: unknown) => isRecord(item) && typeof item["code"] === "string",
    ) &&
    isRecord(value["producers"]) &&
    Object.values(value["producers"]).every(
      (list: unknown) =>
        Array.isArray(list) &&
        list.every(
          (item: unknown) =>
            isRecord(item) &&
            typeof item["filePath"] === "string" &&
            typeof item["repeatable"] === "boolean",
        ),
    )
  );
}

/**
 * pg-topo's analysis of the schema files, cached on the pg-topo version and
 * each file's content: on a 537-table schema `analyzeAndSort` took 12 to 15 s
 * of a 30 s doctor run, most of it in `producerIndicesForRequirement`
 * (supabase/pg-toolbelt#659).
 */
const TOPO_FACTS: FactsKind<TopoFacts> = {
  name: "pg-topo",
  version: 1,
  revive: (value) => (isTopoFacts(value) ? value : undefined),
};

// pg-delta's schema apply ignores the DUPLICATE_PRODUCER pg-topo reports and
// loads both statements, so PD125 reports it (supabase/pg-toolbelt#694).
function duplicates(
  facts: TopoFacts,
  files: readonly string[],
  cwd: string,
): readonly DoctorFinding[] {
  const refs = new Map<string, TopoRef>();
  for (const diagnostic of facts.diagnostics) {
    const ref = duplicateRef(diagnostic);
    if (ref !== undefined) {
      refs.set(refKey(ref), ref);
    }
  }
  const findings: DoctorFinding[] = [];
  for (const [key, ref] of refs) {
    const producers = facts.producers[key] ?? [];
    // Workaround for supabase/pg-toolbelt#598: remove once pg-topo stops
    // reporting repeated `create schema if not exists` as DUPLICATE_PRODUCER.
    if (
      producers.length > 0 &&
      producers.every((producer) => producer.repeatable)
    ) {
      continue;
    }
    const where = [
      ...new Set(
        producers.map((producer) => rel(cwd, fileOf(files, producer.filePath))),
      ),
    ];
    findings.push({
      code: "PD125",
      severity: "warning",
      target: key,
      message: `pg-topo: ${where.join(" and ")} each create ${ref.kind} ${ref.schema === undefined ? "" : `${ref.schema}.`}${ref.name}, which better-supabase reports as BS722`,
      fix: "keep one statement that creates it in the schema directory",
    });
  }
  return findings;
}

function cycles(
  diagnostics: readonly TopoDiagnostic[],
  files: readonly string[],
  cwd: string,
): readonly DoctorFinding[] {
  return diagnostics.flatMap((diagnostic): DoctorFinding[] => {
    if (diagnostic.code !== "CYCLE_DETECTED") {
      return [];
    }
    const keys = diagnostic.details?.["cycleObjectKeys"];
    const objects = Array.isArray(keys)
      ? keys.filter((key): key is string => typeof key === "string")
      : [];
    const file =
      diagnostic.statementId === undefined
        ? ""
        : `${rel(cwd, fileOf(files, diagnostic.statementId.filePath))}: `;
    return [
      {
        code: "PD125",
        severity: "warning",
        target: objects.join(" "),
        message: `pg-topo: ${file}${diagnostic.message} (${objects.join(", ")})`,
        fix: "split the statements, or add a -- pg-topo:requires line to the one that depends on the other",
      },
    ];
  });
}

// Only tables `rls.tables` names are reported. pg-topo also reports built-in
// types, unqualified built-in calls and Supabase-provided schemas as
// unresolved, and a self-recursive function's call to itself:
// supabase/pg-toolbelt#596, supabase/pg-toolbelt#597, supabase/pg-toolbelt#601,
// supabase/pg-toolbelt#663 and supabase/pg-toolbelt#690.
function unresolvedTables(
  diagnostics: readonly TopoDiagnostic[],
  input: DoctorInput,
  files: readonly string[],
): readonly DoctorFinding[] {
  const tables = configTables(input);
  const seen = new Set<string>();
  return diagnostics.flatMap((diagnostic): DoctorFinding[] => {
    const ref = diagnostic.objectRefs?.[0];
    if (
      diagnostic.code !== "UNRESOLVED_DEPENDENCY" ||
      ref?.kind !== "table" ||
      diagnostic.statementId === undefined
    ) {
      return [];
    }
    const table = `${ref.schema ?? "public"}.${ref.name}`;
    const file = rel(input.cwd, fileOf(files, diagnostic.statementId.filePath));
    if (!tables.has(table) || seen.has(`${file}:${table}`)) {
      return [];
    }
    seen.add(`${file}:${table}`);
    return [
      {
        code: "PD125",
        severity: "warning",
        target: `${file}:${table}`,
        message: `pg-topo: ${file} reads ${table}, which rls.tables names, and no file in the schema directory creates it`,
        fix: `add create table ${table} to the schema directory, or fix the table name in rls.tables`,
      },
    ];
  });
}

/**
 * PD125: pg-topo's dependency analysis of the declarative schema directory. It
 * reports cycles, an object two statements create, and a table `rls.tables`
 * names that no schema file creates. A schema that only `create schema if not
 * exists` statements create is left out (supabase/pg-toolbelt#598). Under
 * better-supabase's doctor, BS722 and BS723 report cycles and duplicates.
 */
export async function pd125(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const schemas = resolveSchemas(input.cwd, input.config);
  if (schemas.mode !== "pg-delta") {
    return [];
  }
  const files = sqlFiles(input.cwd, [schemas.schemaDir]);
  if (files.length === 0) {
    return [];
  }
  const loaded = await loadPgTopo(input.cwd);
  if (loaded === undefined) {
    return [
      {
        code: "PD125",
        severity: "info",
        message: `${PG_TOPO} is not installed, so doctor does not check the dependency order of ${schemas.schemaDir}`,
        fix: `install ${PG_TOPO} as a dev dependency; better-supabase installs it`,
      },
    ];
  }
  const read = filesOf(input);
  const texts = files.map((file) => read.read(file));
  const facts = await cachedFacts(
    TOPO_FACTS,
    [loaded.version, ...texts.map((text) => sha256(text))].join("\n"),
    async () => topoFacts(await loaded.topo.analyzeAndSort(texts)),
  );
  const unresolved = unresolvedTables(facts.diagnostics, input, files);
  if (await underBetterSupabaseDoctor(input)) {
    return unresolved;
  }
  return [
    ...cycles(facts.diagnostics, files, input.cwd),
    ...duplicates(facts, files, input.cwd),
    ...unresolved,
  ];
}
