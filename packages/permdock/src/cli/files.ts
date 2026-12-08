import { randomBytes } from "node:crypto";
import {
  existsSync,
  globSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, extname, join, relative, resolve } from "node:path";

const SOURCE_EXT: ReadonlySet<string> = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mts",
  ".cts",
]);
const SKIP_DIRS: ReadonlySet<string> = new Set([
  "node_modules",
  "dist",
  ".next",
  ".turbo",
  "coverage",
  ".git",
]);

const PACKAGE_SKIP_DIRS: ReadonlySet<string> = new Set([
  "node_modules",
  ".git",
]);

export function listSourceFiles(
  cwd: string,
  srcPath: readonly string[],
): readonly string[] {
  const out = new Set<string>();
  const direct = new Set<string>();
  for (const entry of srcPath) {
    if (/[*?[{]/u.test(entry)) {
      collectGlob(cwd, entry, out, direct);
      continue;
    }
    collectRoot(resolve(cwd, entry), out, skipDirsFor(entry), direct);
  }
  // A walked file that is not a link is its directory's real path plus its
  // name, so a 9,000-file tree resolves each directory once, not each file.
  const realDirs = new Map<string, string>();
  const realDir = (dir: string): string => {
    let real = realDirs.get(dir);
    if (real === undefined) {
      real = realPath(dir);
      realDirs.set(dir, real);
    }
    return real;
  };
  const byRealPath = new Map<string, string>();
  for (const file of [...out].toSorted()) {
    const real = direct.has(file)
      ? realPath(file)
      : join(realDir(dirname(file)), basename(file));
    if (!byRealPath.has(real)) {
      byRealPath.set(real, file);
    }
  }
  return [...byRealPath.values()].toSorted();
}

function segments(path: string): readonly string[] {
  return path.split(/[\\/]/u).filter((part) => part !== "" && part !== ".");
}

/**
 * Installed packages often ship only `dist`; their own dependencies are never
 * walked.
 */
function skipDirsFor(path: string): ReadonlySet<string> {
  return segments(path).includes("node_modules")
    ? PACKAGE_SKIP_DIRS
    : SKIP_DIRS;
}

function realPath(file: string): string {
  try {
    return realpathSync(file);
  } catch {
    return file;
  }
}

/**
 * `direct` collects the files whose own path may be a link: a root named as a
 * file and a walked symbolic link.
 */
function collectGlob(
  cwd: string,
  pattern: string,
  out: Set<string>,
  direct: Set<string>,
): void {
  const literal = segments(pattern);
  const matches = globSync(pattern, {
    cwd,
    exclude: (path: string) => {
      const parts = segments(path);
      const name = basename(path);
      return SKIP_DIRS.has(name) && literal[parts.length - 1] !== name;
    },
  });
  for (const match of matches) {
    collectRoot(resolve(cwd, match), out, skipDirsFor(match), direct);
  }
}

function collectRoot(
  root: string,
  out: Set<string>,
  skip: ReadonlySet<string>,
  direct: Set<string>,
): void {
  if (!existsSync(root)) {
    return;
  }
  const stats = statSync(root);
  if (stats.isFile()) {
    if (SOURCE_EXT.has(extname(root))) {
      out.add(root);
      direct.add(root);
    }
    return;
  }
  walkDir(root, out, skip, direct);
}

/**
 * The directory entry's type decides without a `stat`; only a symbolic link is
 * followed with one, as `statSync` did for every entry.
 */
function walkDir(
  dir: string,
  out: Set<string>,
  skip: ReadonlySet<string>,
  direct: Set<string>,
): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const { name } = entry;
    if (name.startsWith(".") && name !== ".agents") {
      continue;
    }
    if (skip.has(name)) {
      continue;
    }
    const full = join(dir, name);
    let directory = entry.isDirectory();
    let file = entry.isFile();
    if (entry.isSymbolicLink()) {
      const stats = statSync(full, { throwIfNoEntry: false });
      directory = stats?.isDirectory() === true;
      file = stats?.isFile() === true;
    }
    if (directory) {
      walkDir(full, out, skip, direct);
      continue;
    }
    if (
      file &&
      SOURCE_EXT.has(extname(name)) &&
      !name.endsWith(".generated.ts")
    ) {
      out.add(full);
      if (entry.isSymbolicLink()) {
        direct.add(full);
      }
    }
  }
}

/**
 * The `.sql` files under each entry: a glob, a file, or a directory searched
 * recursively. `order: 'entry'` keeps each entry's matches together in entry
 * order (how `supabase db diff` reads `schema_paths`); the default sorts all
 * paths.
 */
export function sqlFiles(
  cwd: string,
  entries: readonly string[],
  options: { readonly order?: "path" | "entry" } = {},
): string[] {
  const seen = new Set<string>();
  const ordered: string[] = [];
  for (const entry of entries) {
    const abs = resolve(cwd, entry);
    const isGlob = /[*?[{]/u.test(entry);
    if (
      !isGlob &&
      statSync(abs, { throwIfNoEntry: false })?.isFile() === true
    ) {
      if (!seen.has(abs)) {
        seen.add(abs);
        ordered.push(abs);
      }
      continue;
    }
    const pattern = isGlob ? entry : `${entry}/**/*.sql`;
    for (const match of globSync(pattern, { cwd }).toSorted()) {
      const path = resolve(cwd, match);
      if (path.endsWith(".sql") && !seen.has(path)) {
        seen.add(path);
        ordered.push(path);
      }
    }
  }
  return options.order === "entry" ? ordered : ordered.toSorted();
}

export function rel(cwd: string, abs: string): string {
  return relative(cwd, abs).split("\\").join("/");
}

export function defaultSrcPath(): readonly string[] {
  return ["./src"];
}

/**
 * Where `doctor` reads source files: `doctor.srcPath`, else `collect.srcPath`,
 * else `./src`.
 */
export function doctorSrcPath(config: {
  readonly collect?: { readonly srcPath?: readonly string[] };
  readonly doctor?: { readonly srcPath?: readonly string[] };
}): readonly string[] {
  return config.doctor?.srcPath ?? config.collect?.srcPath ?? defaultSrcPath();
}

/** The parsed JSON at `path`; throws when it is unreadable or not JSON. */
export function readJsonFile(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}

/**
 * A temp name beside `path` that no other write in any process shares: the
 * process id and 48 random bits. Two writes of one target in one run stage
 * different files, and the module keeps no counter.
 */
export function tempPathFor(path: string): string {
  return `${path}.permdock-${String(process.pid)}-${randomBytes(6).toString("hex")}.tmp`;
}

const TEMP_SUFFIX = /\.permdock-\d+-[0-9a-f]{12}\.tmp$/u;

/** The target a `tempPathFor` name renames onto, or `undefined`. */
export function tempTarget(file: string): string | undefined {
  const match = TEMP_SUFFIX.exec(file);
  return match === null ? undefined : file.slice(0, match.index);
}

/**
 * Writes `text` to `path`, creating its directory first. The bytes land in a
 * temp file beside the target and replace it with one rename, so a reader never
 * sees a partial file. A character device is written in place.
 */
export function writeFileEnsuringDir(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  if (existsSync(path)) {
    try {
      if (statSync(path).isCharacterDevice()) {
        writeFileSync(path, text);
        return;
      }
    } catch {
      // The path disappeared between the exists check and the stat.
    }
  }
  const temp = tempPathFor(path);
  try {
    writeFileSync(temp, text);
    renameSync(temp, path);
  } catch (error) {
    rmSync(temp, { force: true });
    throw error;
  }
}
