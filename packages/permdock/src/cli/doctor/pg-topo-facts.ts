import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";

import { isRecord } from "../../core/compact.ts";
import { importFromApp, resolveFromApp } from "../shared/app-peer.ts";
import { SqlSyntaxError, parseSqlFile } from "../sql/ast.ts";

export const PG_TOPO = "@supabase/pg-topo";

export type TopoRef = {
  readonly kind: string;
  readonly schema?: string;
  readonly name: string;
  readonly signature?: string;
};

type TopoStatementId = {
  readonly filePath: string;
  readonly statementIndex: number;
};

export type TopoDiagnostic = {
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
export function topoVersion(entry: string): string {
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

export async function loadPgTopo(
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

export function refKey(ref: TopoRef): string {
  return `${ref.kind}:${ref.schema ?? ""}:${ref.name}:${ref.signature ?? ""}`;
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

/**
 * What PD125 keeps of one `analyzeAndSort` result: the diagnostics it reports
 * on, and for each object two statements create, the statements' inputs and
 * whether each is a repeatable `create schema if not exists`.
 */
export type TopoFacts = {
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
export function duplicateRef(diagnostic: TopoDiagnostic): TopoRef | undefined {
  const ref = diagnostic.objectRefs?.[0];
  return diagnostic.code === "DUPLICATE_PRODUCER" &&
    diagnostic.details?.["requiredObjectKey"] === undefined
    ? ref
    : undefined;
}

export async function topoFacts(result: TopoResult): Promise<TopoFacts> {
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

export function isTopoFacts(value: unknown): value is TopoFacts {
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
 * pg-topo's analysis of `texts`, in this thread: `undefined` when the app does
 * not install pg-topo.
 */
export async function analyzeTopo(
  cwd: string,
  texts: readonly string[],
): Promise<TopoFacts | undefined> {
  const loaded = await loadPgTopo(cwd);
  return loaded === undefined
    ? undefined
    : topoFacts(await loaded.topo.analyzeAndSort([...texts]));
}

/**
 * The worker beside this module in the source tree, and in the build at
 * `dist/cli/doctor/pg-topo-worker.js` (its own tsdown entry) while this module
 * sits in a shared chunk at the `dist` root.
 */
const WORKER_CANDIDATES = [
  "./pg-topo-worker.ts",
  "./cli/doctor/pg-topo-worker.js",
  "./pg-topo-worker.js",
] as const;

function workerUrl(): URL | undefined {
  for (const candidate of WORKER_CANDIDATES) {
    const url = new URL(candidate, import.meta.url);
    if (existsSync(fileURLToPath(url))) {
      return url;
    }
  }
  return undefined;
}

/**
 * `analyzeTopo` on a worker thread, so the analysis runs beside the doctor's
 * other checks instead of before them (P3). Falls back to this thread when the
 * worker file is missing or the worker fails before it answers.
 */
export function analyzeInWorker(
  cwd: string,
  texts: readonly string[],
): Promise<TopoFacts | undefined> {
  const url = workerUrl();
  if (url === undefined) {
    return analyzeTopo(cwd, texts);
  }
  return new Promise<TopoFacts | undefined>((resolvePromise) => {
    let settled = false;
    const worker = new Worker(url, { workerData: { cwd, texts } });
    const fallback = (): void => {
      if (!settled) {
        settled = true;
        resolvePromise(analyzeTopo(cwd, texts));
      }
    };
    worker.once("message", (value: unknown) => {
      if (settled) {
        return;
      }
      settled = true;
      void worker.terminate();
      if (value === null) {
        resolvePromise(undefined);
      } else if (isTopoFacts(value)) {
        resolvePromise(value);
      } else {
        resolvePromise(analyzeTopo(cwd, texts));
      }
    });
    worker.once("error", fallback);
    worker.once("exit", fallback);
  });
}
