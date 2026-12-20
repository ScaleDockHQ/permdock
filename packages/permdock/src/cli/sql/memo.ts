import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  readFileSync,
  renameSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

import { isRecord } from "../../core/compact.ts";
import { cliVersion } from "../core/version.ts";

type FileEntry = { readonly stamp: string; readonly hash: string };

type ManifestState = {
  readonly dir: string;
  readonly path: string;
  readonly entries: Record<string, unknown>;
  readonly files: Record<string, FileEntry>;
  dirty: boolean;
};

/**
 * One command run's SQL reads. Every reader of a schema or migration file goes
 * through `parseSqlFile`, and a doctor run used to parse the same 1,441 files
 * of a 537-table project four times or more; inside a run each text is parsed
 * once while within the AST budget. Outside one nothing is kept, so a library
 * caller or a watch loop holds no trees between runs.
 */
type SqlRun = {
  readonly parsed: Map<string, Promise<unknown>>;
  /** UTF-16 code units of the texts in `parsed`. */
  parsedLength: number;
  /** The facts directory, or `undefined` when facts stay in memory. */
  readonly factsDir: string | undefined;
  readonly facts: Map<string, Promise<unknown>>;
  readonly manifests: Map<string, ManifestState>;
  /** Synchronous values by slot, then by text: statement ranges. */
  readonly derived: Map<string, Map<string, unknown>>;
  derivedLength: number;
};

const runs = new AsyncLocalStorage<SqlRun>();

/**
 * The most SQL text whose full ASTs a run retains at once. libpg_query trees
 * take roughly four times their SQL text in V8 heap, so 96 MiB covers a
 * 537-table project (~53 MB of schema and migrations) without re-parsing files
 * across doctor passes while bounding RSS on larger repositories via LRU.
 */
const MEMO_LENGTH = 96 * 1024 * 1024;

/** Maximum total SQL text length kept across synchronous derived slots. */
const DERIVED_LENGTH = 128 * 1024 * 1024;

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

function loadManifest(
  run: SqlRun,
  kind: FactsKind<unknown>,
): ManifestState | undefined {
  if (run.factsDir === undefined) {
    return undefined;
  }
  const slot = `${kind.name}-${String(kind.version)}`;
  const cached = run.manifests.get(slot);
  if (cached !== undefined) {
    return cached;
  }
  const dir = join(run.factsDir, slot);
  const path = join(dir, "manifest.json");
  const entries: Record<string, unknown> = Object.create(null);
  const files: Record<string, FileEntry> = Object.create(null);
  const raw = readStored(path);
  if (isRecord(raw) && raw["v"] === 2 && isRecord(raw["entries"])) {
    for (const [key, value] of Object.entries(raw["entries"])) {
      entries[key] = value;
    }
    if (isRecord(raw["files"])) {
      for (const [file, entry] of Object.entries(raw["files"])) {
        if (
          isRecord(entry) &&
          typeof entry["stamp"] === "string" &&
          typeof entry["hash"] === "string"
        ) {
          files[file] = { stamp: entry["stamp"], hash: entry["hash"] };
        }
      }
    }
  }
  const state: ManifestState = { dir, path, entries, files, dirty: false };
  run.manifests.set(slot, state);
  return state;
}

function flushManifests(run: SqlRun): void {
  for (const state of run.manifests.values()) {
    if (!state.dirty) {
      continue;
    }
    store(state.dir, state.path, {
      v: 2,
      entries: state.entries,
      files: state.files,
    });
    state.dirty = false;
  }
}

/**
 * Runs `task` with one SQL memo. `cacheDir` keeps derived facts on disk between
 * runs in one manifest per reader version, keyed on file stat stamps and
 * content hashes; leave it out to keep them for this run only. Inside a run,
 * `task` joins it.
 */
export function withSqlMemo<T>(
  options: { readonly cacheDir?: string | undefined },
  task: () => Promise<T>,
): Promise<T> {
  if (runs.getStore() !== undefined) {
    return task();
  }
  const run: SqlRun = {
    parsed: new Map(),
    parsedLength: 0,
    factsDir:
      options.cacheDir === undefined
        ? undefined
        : join(options.cacheDir, "sql-facts", cliVersion()),
    facts: new Map(),
    manifests: new Map(),
    derived: new Map(),
    derivedLength: 0,
  };
  return runs.run(run, async () => {
    try {
      return await task();
    } finally {
      flushManifests(run);
    }
  });
}

/** `parse(text)`, cached in an LRU bounded by `MEMO_LENGTH` inside a run. */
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
    run.parsed.delete(text);
    run.parsed.set(text, found);
    // SAFETY: the map holds only `parse` results, and `parseSqlFile` is the one parser that stores into it.
    return found as Promise<T>;
  }
  const parsed = parse(text);
  if (text.length <= MEMO_LENGTH) {
    while (
      run.parsedLength + text.length > MEMO_LENGTH &&
      run.parsed.size > 0
    ) {
      const oldest = run.parsed.keys().next().value;
      if (oldest === undefined) {
        break;
      }
      run.parsed.delete(oldest);
      run.parsedLength -= oldest.length;
    }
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
    const existing = values.get(text);
    values.delete(text);
    values.set(text, existing);
    // SAFETY: a slot holds only the values its one `compute` returns.
    return existing as T;
  }
  const value = compute(text);
  if (text.length <= DERIVED_LENGTH) {
    while (run.derivedLength + text.length > DERIVED_LENGTH) {
      let evicted = false;
      for (const map of run.derived.values()) {
        const oldest = map.keys().next().value;
        if (oldest !== undefined) {
          map.delete(oldest);
          run.derivedLength -= oldest.length;
          evicted = true;
          break;
        }
      }
      if (!evicted) {
        break;
      }
    }
    values.set(text, value);
    run.derivedLength += text.length;
  }
  return value;
}

export function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

/** Nanosecond stat stamp (`mtimeNs:ctimeNs:size:ino`) for warm-cache lookup. */
export function fileStamp(file: string): string | undefined {
  try {
    const info = statSync(file, { bigint: true });
    return `${String(info.mtimeNs)}:${String(info.ctimeNs)}:${String(info.size)}:${String(info.ino)}`;
  } catch {
    return undefined;
  }
}

/** One kind of fact derived from one SQL text. */
export type SqlFactsReader<T> = FactsKind<T> & {
  readonly read: (text: string) => Promise<T>;
};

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
 * value also comes from, and goes to, one packed manifest per kind version,
 * keyed by the key's SHA-256 and flushed once when `withSqlMemo` finishes.
 * `key` must name every input `compute` reads.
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
  const id = `${kind.name}\u0000${String(kind.version)}\u0000${hash}`;
  const found = run.facts.get(id);
  if (found !== undefined) {
    // SAFETY: entries under a kind's name and version hold only that kind's values.
    return found as Promise<T>;
  }
  const value = (async (): Promise<T> => {
    const manifest = loadManifest(run, kind);
    if (manifest === undefined) {
      return compute();
    }
    const stored = kind.revive(manifest.entries[hash]);
    if (stored !== undefined) {
      return stored;
    }
    const computed = await compute();
    manifest.entries[hash] = computed;
    manifest.dirty = true;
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

/**
 * `reader.read(...)` for a SQL file on disk, checking the manifest's `(path,
 * mtimeNs, ctimeNs, size, ino)` index before reading or hashing the file. Falls
 * back to content hashing when the stamp is absent or changed.
 */
export function sqlFileFacts<T>(
  reader: SqlFactsReader<T>,
  file: string,
): Promise<T> {
  const run = runs.getStore();
  if (run === undefined) {
    return reader.read(readFileSync(file, "utf8"));
  }
  const stamp = fileStamp(file);
  const fileKey =
    stamp === undefined
      ? undefined
      : `${reader.name}\u0000${String(reader.version)}\u0000file\u0000${file}\u0000${stamp}`;
  if (fileKey !== undefined) {
    const found = run.facts.get(fileKey);
    if (found !== undefined) {
      // SAFETY: entries under a kind's name and version hold only that kind's values.
      return found as Promise<T>;
    }
  }
  const promise = (async (): Promise<T> => {
    const manifest = loadManifest(run, reader);
    if (manifest !== undefined && stamp !== undefined) {
      const indexed = manifest.files[file];
      if (indexed?.stamp === stamp) {
        const stored = reader.revive(manifest.entries[indexed.hash]);
        if (stored !== undefined) {
          return stored;
        }
      }
    }
    const text = readFileSync(file, "utf8");
    const hash = sha256(text);
    const computed = await cachedFacts(reader, text, () => reader.read(text));
    if (manifest !== undefined && stamp !== undefined) {
      manifest.files[file] = { stamp, hash };
      manifest.dirty = true;
    }
    return computed;
  })();
  if (fileKey !== undefined) {
    run.facts.set(fileKey, promise);
  }
  return promise;
}
