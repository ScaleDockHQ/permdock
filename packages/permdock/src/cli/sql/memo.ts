import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { cliVersion } from "../core/version.ts";

/**
 * One command run's SQL reads. Every reader of a schema or migration file goes
 * through `parseSqlFile`, and a doctor run used to parse the same 1,441 files
 * of a 537-table project four times or more; inside a run each text is parsed
 * once. Outside one nothing is kept, so a library caller or a watch loop holds
 * no trees between runs.
 */
type SqlRun = {
  readonly parsed: Map<string, Promise<unknown>>;
  /** UTF-16 code units of the texts in `parsed`. */
  parsedLength: number;
  /** The facts directory, or `undefined` when facts stay in memory. */
  readonly factsDir: string | undefined;
  readonly facts: Map<string, Promise<unknown>>;
  /** Synchronous values by slot, then by text: statement ranges. */
  readonly derived: Map<string, Map<string, unknown>>;
};

const runs = new AsyncLocalStorage<SqlRun>();

/**
 * The most SQL text whose trees a run keeps. Trees take about four times their
 * text: 53 MB of schema and migrations held about 200 MB. A larger project
 * parses the texts past this budget each time it reads them.
 */
const MEMO_LENGTH = 96 * 1024 * 1024;

/**
 * Runs `task` with one SQL memo. `cacheDir` keeps derived facts on disk between
 * runs, keyed on each file's content hash and the reader's version; leave it
 * out to keep them for this run only. Inside a run, `task` joins it.
 */
export function withSqlMemo<T>(
  options: { readonly cacheDir?: string | undefined },
  task: () => Promise<T>,
): Promise<T> {
  if (runs.getStore() !== undefined) {
    return task();
  }
  return runs.run(
    {
      parsed: new Map(),
      parsedLength: 0,
      factsDir:
        options.cacheDir === undefined
          ? undefined
          : join(options.cacheDir, "sql-facts", cliVersion()),
      facts: new Map(),
      derived: new Map(),
    },
    task,
  );
}

/** `parse(text)`, once per text inside a `withSqlMemo` run. */
export function memoParse<T>(
  text: string,
  parse: (text: string) => Promise<T>,
): Promise<T> {
  const run = runs.getStore();
  if (run === undefined) {
    return parse(text);
  }
  const found = run.parsed.get(text);
  if (found !== undefined) {
    // SAFETY: the map holds only `parse` results, and `parseSqlFile` is the one parser that stores into it.
    return found as Promise<T>;
  }
  const parsed = parse(text);
  if (run.parsedLength + text.length <= MEMO_LENGTH) {
    run.parsed.set(text, parsed);
    run.parsedLength += text.length;
  }
  return parsed;
}

/**
 * `compute(text)`, once per slot and text inside a run: for a value that is
 * cheap to keep and costs a pass over the whole text, such as its statement
 * ranges, which a doctor run otherwise splits once per check.
 */
export function memoDerived<T>(
  slot: string,
  text: string,
  compute: (text: string) => T,
): T {
  const run = runs.getStore();
  if (run === undefined) {
    return compute(text);
  }
  let values = run.derived.get(slot);
  if (values === undefined) {
    values = new Map();
    run.derived.set(slot, values);
  }
  if (values.has(text)) {
    // SAFETY: a slot holds only the values its one `compute` returns.
    return values.get(text) as T;
  }
  const value = compute(text);
  values.set(text, value);
  return value;
}

export function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

/** One kind of fact derived from one SQL text. */
export type SqlFactsReader<T> = FactsKind<T> & {
  readonly read: (text: string) => Promise<T>;
};

function readStored(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return undefined;
  }
}

/**
 * Writes beside the final name and renames, so a reader never sees half a file.
 * A cache that cannot be written is not an error: the next run reads the SQL
 * again.
 */
function store(dir: string, path: string, value: unknown): void {
  try {
    mkdirSync(dir, { recursive: true });
    const temporary = `${path}.${String(process.pid)}.tmp`;
    writeFileSync(temporary, JSON.stringify(value));
    renameSync(temporary, path);
  } catch {
    // Read-only or full disk: the facts stay in memory for this run.
  }
}

/** What names and validates one kind of cached value. */
export type FactsKind<T> = {
  /** Kebab-case, unique among kinds. */
  readonly name: string;
  /** Bump when the computation changes what it returns for the same input. */
  readonly version: number;
  /** Checks a value read back from disk; `undefined` rejects it. */
  readonly revive: (value: unknown) => T | undefined;
};

/**
 * `compute()`, once per kind and key inside a run. With a facts directory the
 * value also comes from, and goes to, a file named by the key's SHA-256, so the
 * next run with the same key does not compute it either. `key` must name every
 * input `compute` reads.
 */
export function cachedFacts<T>(
  kind: FactsKind<T>,
  key: string,
  compute: () => Promise<T>,
): Promise<T> {
  const run = runs.getStore();
  if (run === undefined) {
    return compute();
  }
  const hash = sha256(key);
  const id = `${kind.name}\u0000${hash}`;
  const found = run.facts.get(id);
  if (found !== undefined) {
    // SAFETY: entries under a kind's name hold only that kind's values.
    return found as Promise<T>;
  }
  const value = (async (): Promise<T> => {
    if (run.factsDir === undefined) {
      return compute();
    }
    const dir = join(run.factsDir, `${kind.name}-${String(kind.version)}`);
    const path = join(dir, `${hash}.json`);
    const stored = kind.revive(readStored(path));
    if (stored !== undefined) {
      return stored;
    }
    const computed = await compute();
    store(dir, path, computed);
    return computed;
  })();
  run.facts.set(id, value);
  return value;
}

/** `reader.read(text)` through `cachedFacts`, keyed on the text. */
export function sqlFacts<T>(
  reader: SqlFactsReader<T>,
  text: string,
): Promise<T> {
  return cachedFacts(reader, text, () => reader.read(text));
}
