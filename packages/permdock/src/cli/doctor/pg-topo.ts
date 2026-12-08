import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";
import type { FactsKind } from "../sql/memo.ts";
import type { TopoDiagnostic, TopoFacts, TopoRef } from "./pg-topo-facts.ts";

import { rel, sqlFiles } from "../files.ts";
import { resolveFromApp } from "../shared/app-peer.ts";
import { filesOf } from "../shared/doctor-files.ts";
import { cachedFacts, sha256 } from "../sql/memo.ts";
import { resolveSchemas } from "../supabase-schemas.ts";
import { tableOf } from "./perf-sql.ts";
import {
  PG_TOPO,
  analyzeInWorker,
  duplicateRef,
  isTopoFacts,
  refKey,
  topoVersion,
} from "./pg-topo-facts.ts";
import { underBetterSupabaseDoctor } from "./policy-count.ts";

/**
 * `<input:3>` is the fourth SQL text passed to `analyzeAndSort`. Workaround for
 * supabase/pg-toolbelt#599: remove once `analyzeAndSort` takes named inputs and
 * reports them in `statementId.filePath`.
 */
function fileOf(files: readonly string[], filePath: string): string {
  const index = /^<input:(\d+)>$/u.exec(filePath)?.[1];
  return index === undefined ? filePath : (files[Number(index)] ?? filePath);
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

/** pg-topo resolved from the app but its module did not load. */
class TopoUnavailable extends Error {}

/**
 * The pg-topo facts of the schema files: from the facts cache, else from a
 * worker thread. `prestartPd125` and `pd125` share the one promise through the
 * run's memo, so the analysis started early is the one the check reads.
 */
async function topoFactsOf(
  input: DoctorInput,
  files: readonly string[],
): Promise<TopoFacts | undefined> {
  const entry = resolveFromApp(input.cwd, PG_TOPO);
  if (entry === undefined) {
    return undefined;
  }
  const read = filesOf(input);
  const texts = files.map((file) => read.read(file));
  try {
    return await cachedFacts(
      TOPO_FACTS,
      [topoVersion(entry), ...texts.map((text) => sha256(text))].join("\n"),
      async () => {
        const facts = await analyzeInWorker(input.cwd, texts);
        if (facts === undefined) {
          throw new TopoUnavailable();
        }
        return facts;
      },
    );
  } catch (error) {
    if (error instanceof TopoUnavailable) {
      return undefined;
    }
    throw error;
  }
}

/**
 * Starts PD125's pg-topo analysis on a worker thread, so it runs while the
 * checks before PD125 do (P3). `pd125` then reads the same promise. Call it
 * inside the doctor's memo run, or it starts work nothing reads.
 */
export function prestartPd125(input: DoctorInput): void {
  const schemas = resolveSchemas(input.cwd, input.config);
  if (schemas.mode !== "pg-delta") {
    return;
  }
  const files = sqlFiles(input.cwd, [schemas.schemaDir]);
  if (files.length === 0) {
    return;
  }
  // pd125 awaits the same promise and reports its failure.
  topoFactsOf(input, files).catch(() => undefined);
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
  const facts = await topoFactsOf(input, files);
  if (facts === undefined) {
    return [
      {
        code: "PD125",
        severity: "info",
        message: `${PG_TOPO} is not installed, so doctor does not check the dependency order of ${schemas.schemaDir}`,
        fix: `install ${PG_TOPO} as a dev dependency; better-supabase installs it`,
      },
    ];
  }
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
