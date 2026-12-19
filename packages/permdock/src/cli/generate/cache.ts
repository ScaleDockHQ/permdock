import { createHash } from "node:crypto";
import {
  existsSync,
  globSync,
  readdirSync,
  readFileSync,
  statSync,
} from "node:fs";
import { join, relative } from "node:path";

import type { StagedFiles } from "./plugin.ts";

import { canonicalJson } from "../../core/canonical-json.ts";
import { writeFileEnsuringDir } from "../files.ts";

/** Cache entries this process understands. An older or newer file is ignored. */
const FORMAT = 1;

const GLOB_CHARS = /[*?[\]{}]/u;

export type CacheFile = {
  readonly path: string;
  readonly hash: string;
  readonly plugin: string;
};

export type CacheEntry = {
  readonly format: typeof FORMAT;
  readonly files: readonly CacheFile[];
  readonly notes?: readonly string[];
};

export function hashText(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function withoutFunctions(value: unknown, path: Set<object>): unknown {
  if (typeof value === "function") {
    return `fn:${Function.prototype.toString.call(value)}`;
  }
  if (value === null || typeof value !== "object" || path.has(value)) {
    return value;
  }
  path.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item: unknown) => withoutFunctions(item, path));
    }
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      out[key] = withoutFunctions(Reflect.get(value, key), path);
    }
    return out;
  } finally {
    path.delete(value);
  }
}

/**
 * Canonical text of plugin options or config. A function member contributes its
 * source text, so editing a callback is a different key.
 */
export function optionsKey(value: unknown): string {
  return canonicalJson(withoutFunctions(value, new Set()));
}

function isGlob(pattern: string): boolean {
  return GLOB_CHARS.test(pattern);
}

function filesIn(cwd: string, path: string): readonly string[] {
  if (isGlob(path)) {
    return globSync(path, { cwd })
      .map((entry) => entry.replaceAll("\\", "/"))
      .filter((entry) => {
        const abs = join(cwd, entry);
        return existsSync(abs) && statSync(abs).isFile();
      })
      .toSorted();
  }
  const abs = join(cwd, path);
  if (!existsSync(abs)) {
    return [];
  }
  if (!statSync(abs).isDirectory()) {
    return [path.replaceAll("\\", "/")];
  }
  return readdirSync(abs, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) =>
      relative(cwd, join(entry.parentPath, entry.name)).replaceAll("\\", "/"),
    )
    .toSorted();
}

/**
 * Expands files, directories, and glob patterns relative to `cwd` into a
 * sorted, deduplicated list of relative file paths.
 */
export function expandInputPaths(
  cwd: string,
  paths: readonly string[],
): readonly string[] {
  return [...new Set(paths.flatMap((path) => filesIn(cwd, path)))].toSorted();
}

/**
 * One line per input file: path and content hash. Directories and globs expand
 * to every matching file, and pattern match counts are included so additions
 * and deletions always change the key.
 */
export function inputsKey(
  cwd: string,
  paths: readonly string[],
): readonly string[] {
  const markers: string[] = [];
  const collected = new Set<string>();
  for (const path of paths) {
    const matched = filesIn(cwd, path);
    if (isGlob(path)) {
      markers.push(`glob:${path}:${String(matched.length)}`);
    }
    for (const file of matched) {
      collected.add(file);
    }
  }
  return [
    ...markers.toSorted(),
    ...[...collected]
      .toSorted()
      .map(
        (file) => `${file}:${hashText(readFileSync(join(cwd, file), "utf8"))}`,
      ),
  ];
}

export type TaskCacheKeyInput = {
  readonly cwd: string;
  readonly plugin: {
    readonly name: string;
    readonly version: string;
    readonly apiVersion: number;
  };
  readonly task: {
    readonly id: string;
    readonly out: string;
    readonly after?: boolean;
    readonly inputs?: readonly string[];
  };
  readonly inputFiles: readonly string[];
  readonly options: unknown;
  readonly resolvedConfig: unknown;
  readonly modelJson: string;
  readonly importGraph: readonly string[];
  readonly upstream: StagedFiles;
};

/** Computes a deterministic per-task cache key including upstream staged hashes. */
export function taskCacheKey(input: TaskCacheKeyInput): string {
  const upstreamLines = [...input.upstream.entries()]
    .toSorted(([a], [b]) => a.localeCompare(b))
    .map(([path, contents]) => `upstream:${path}:${hashText(contents)}`);
  return hashText(
    [
      `format:${String(FORMAT)}`,
      `plugin:${input.plugin.name}@${input.plugin.version}:api=${String(input.plugin.apiVersion)}`,
      `task:${input.task.id}:${input.task.out}:${String(input.task.after === true)}`,
      `options:${optionsKey(input.options)}`,
      ...inputsKey(input.cwd, cwdPaths(input.inputFiles, input.task.inputs)),
      `config:${optionsKey(input.resolvedConfig)}`,
      ...inputsKey(input.cwd, [
        "supabase/config.json",
        "supabase/config.jsonc",
        "supabase/config.toml",
      ]),
      `model:${input.modelJson}`,
      ...input.importGraph,
      ...upstreamLines,
    ].join("\n"),
  );
}

function cwdPaths(
  inputFiles: readonly string[],
  taskInputs: readonly string[] | undefined,
): readonly string[] {
  return taskInputs === undefined ? inputFiles : [...inputFiles, ...taskInputs];
}

/**
 * `node_modules/.cache/permdock/v1` under `cwd`, unless `override` or
 * `PERMDOCK_CACHE_DIR` names another directory. The `v1` segment is the format;
 * a different segment is never read.
 */
export function cacheDirectory(cwd: string, override?: string): string {
  const root =
    override ??
    process.env["PERMDOCK_CACHE_DIR"] ??
    join(cwd, "node_modules", ".cache", "permdock");
  return join(root, "v1");
}

function entryPath(dir: string, key: string): string {
  return join(dir, key);
}

export function readCache(dir: string, key: string): CacheEntry | undefined {
  const path = entryPath(dir, key);
  if (!existsSync(path)) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
    if (!isEntry(parsed)) {
      return undefined;
    }
    return parsed;
  } catch {
    return undefined;
  }
}

function isEntry(value: unknown): value is CacheEntry {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  if (!("format" in value) || value.format !== FORMAT) {
    return false;
  }
  if (!("files" in value) || !Array.isArray(value.files)) {
    return false;
  }
  for (const item of value.files) {
    if (cacheFile(item) === undefined) {
      return false;
    }
  }
  if (
    "notes" in value &&
    value.notes !== undefined &&
    (!Array.isArray(value.notes) ||
      !value.notes.every((note: unknown) => typeof note === "string"))
  ) {
    return false;
  }
  return true;
}

function cacheFile(value: unknown): CacheFile | undefined {
  if (value === null || typeof value !== "object") {
    return undefined;
  }
  const path: unknown = Reflect.get(value, "path");
  const hash: unknown = Reflect.get(value, "hash");
  const plugin: unknown = Reflect.get(value, "plugin");
  if (
    typeof path !== "string" ||
    typeof hash !== "string" ||
    typeof plugin !== "string"
  ) {
    return undefined;
  }
  return { path, hash, plugin };
}

/** A hit whose recorded hashes still match the files on disk. */
export function cacheHit(cwd: string, entry: CacheEntry): boolean {
  return entry.files.every((file) => {
    const path = join(cwd, file.path);
    if (!existsSync(path)) {
      return false;
    }
    return hashText(readFileSync(path, "utf8")) === file.hash;
  });
}

export function writeCache(
  dir: string,
  key: string,
  files: readonly CacheFile[],
  notes?: readonly string[],
): void {
  const entry: CacheEntry = {
    format: FORMAT,
    files,
    ...(notes !== undefined && notes.length > 0 ? { notes } : {}),
  };
  const body = `${JSON.stringify(entry)}\n`;
  writeFileEnsuringDir(entryPath(dir, key), body);
}
