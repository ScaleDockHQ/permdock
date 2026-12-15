import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** The files agents read to learn the commands and paths of the repository. */
const AGENT_DOCS = [
  "AGENTS.md",
  "README.md",
  "CONTRIBUTING.md",
  ".agents/rules/*.mdc",
  "docs/agents/*.md",
  "apps/docs/content/docs/**/*.mdx",
] as const;

/** Files whose backticked paths are checked: the guides an agent follows. */
const PATH_DOCS = [
  "AGENTS.md",
  ".agents/rules/*.mdc",
  "docs/agents/*.md",
] as const;

/** The marker a probe script prints, so a run that reaches the script shows it. */
const MARKER = "permdock-script-reached";

/** The turbo block that Turborepo writes at the end of a guide and re-adds. */
const MANAGED = "# This is NOT the Turborepo you know";

function lines(path: string, root: string): readonly string[] {
  const text = readFileSync(join(root, path), "utf8");
  const managed = text.indexOf(MANAGED);
  return (managed === -1 ? text : text.slice(0, managed)).split("\n");
}

function globMatches(pattern: string, file: string): boolean {
  const source = pattern
    .replaceAll(".", String.raw`\.`)
    .replaceAll("**/", "\u0000")
    .replaceAll("*", "[^/]*")
    .replaceAll("\u0000", "(?:.*/)?");
  return new RegExp(`^${source}$`, "u").test(file);
}

function expand(patterns: readonly string[], root: string): readonly string[] {
  return patterns
    .flatMap((pattern) =>
      pattern.includes("*")
        ? readdirSync(root, { recursive: true, encoding: "utf8" }).filter(
            (file) => globMatches(pattern, file),
          )
        : [pattern],
    )
    .filter((file) => existsSync(join(root, file)))
    .toSorted();
}

/** The name and aliases on one line of the `Commands:` list of `pnpm help`. */
function commandNames(line: string): readonly string[] {
  const match = /^ {2}(\S+)\s{2,}.*?(?:\[aliases?: ([^\]]+)\])?$/u.exec(line);
  return match === null
    ? []
    : [match[1] ?? "", ...(match[2] ?? "").split(", ")].filter(
        (name) => name !== "",
      );
}

/** The command names, with aliases, that `pnpm help` lists. */
export function pnpmBuiltins(help: string): ReadonlySet<string> {
  const rows = help.split("\n");
  const start = rows.indexOf("Commands:") + 1;
  const end = rows.indexOf("", start);
  return new Set(
    start === 0
      ? []
      : rows.slice(start, end).flatMap((row) => commandNames(row)),
  );
}

/**
 * Whether `pnpm <name>` runs a script of that name: a throwaway project whose
 * only script prints a marker is run, because pnpm forwards some built-ins
 * (`test`, `start`) to the script and runs its own for others (`doctor`).
 */
function reachesScript(name: string): boolean {
  const dir = mkdtempSync(join(tmpdir(), "permdock-pnpm-probe-"));
  try {
    writeFileSync(
      join(dir, "package.json"),
      JSON.stringify({ name: "probe", scripts: { [name]: `echo ${MARKER}` } }),
    );
    const run = spawnSync("pnpm", [name], {
      cwd: dir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 30_000,
    });
    return `${run.stdout}${run.stderr}`.includes(MARKER);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Root scripts that `pnpm <name>` never reaches because pnpm has a built-in of
 * that name, found by running pnpm against each candidate.
 */
export function shadowedScripts(
  root: string,
  help = execFileSync("pnpm", ["--help"], { encoding: "utf8" }),
): readonly string[] {
  // SAFETY: the root package.json is the repository's own manifest
  const { scripts = {} } = JSON.parse(
    readFileSync(join(root, "package.json"), "utf8"),
  ) as { readonly scripts?: Readonly<Record<string, string>> };
  const builtins = pnpmBuiltins(help);
  return Object.keys(scripts).filter(
    (name) => builtins.has(name) && !reachesScript(name),
  );
}

/** Docs that tell a reader to run `pnpm <name>` for a script pnpm shadows. */
export function shadowedScriptDrift(
  root: string,
  shadowed = shadowedScripts(root),
): readonly string[] {
  if (shadowed.length === 0) {
    return [];
  }
  const found: string[] = [];
  for (const file of expand(AGENT_DOCS, root)) {
    for (const [index, line] of lines(file, root).entries()) {
      for (const [, name = ""] of line.matchAll(
        /\bpnpm\s+([a-z][\w:-]*)(?![\w:-])/gu,
      )) {
        if (shadowed.includes(name)) {
          found.push(
            `${file}:${index + 1} documents pnpm ${name}, which runs pnpm's built-in; write pnpm run ${name}`,
          );
        }
      }
    }
  }
  return found;
}

/** Tracked files and untracked files that Git does not ignore. */
function repositoryFiles(root: string): readonly string[] {
  return execFileSync(
    "git",
    ["ls-files", "--cached", "--others", "--exclude-standard"],
    { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
  )
    .split("\n")
    .filter((file) => file !== "");
}

/**
 * A backticked span is a path when it is made of path characters only and has a
 * folder part: a slash, then a file with a source or document extension, or a
 * folder ending in `/`. A bare file name such as `zod.ts` is not checked,
 * because the guides use one to name a file a command generates in a project.
 */
const PATH =
  /^(?:[\w@.-]+\/)+[\w@-][\w@.-]*(?:\.(?:ts|tsx|mts|mjs|js|json|jsonc|md|mdc|mdx|yml|yaml|sql|sh|css|toml)|\/)$|^[\w@-][\w@.-]*\/$/u;

/**
 * Backticked paths in the guides that match nothing in the tree. A path matches
 * when it is a whole-segment suffix of a file that exists, so
 * `getting-started/naming.mdx` and `kit.ts` resolve without a base folder. A
 * folder (`src/`) matches the same way against the folders of those files, but
 * only when its first segment is a folder at the repository root, because a
 * bare `dist/` or `public/` names build output that a checkout lacks.
 */
export function missingPathDrift(
  root: string,
  files = repositoryFiles(root),
): readonly string[] {
  const suffixes = new Set<string>();
  const topLevel = new Set<string>();
  for (const file of files) {
    const parts = file.split("/");
    topLevel.add(parts[0] ?? "");
    for (let start = 0; start < parts.length; start += 1) {
      suffixes.add(parts.slice(start).join("/"));
      if (start > 0) {
        suffixes.add(`${parts.slice(start).join("/")}/`);
      }
    }
    for (let end = 1; end < parts.length; end += 1) {
      for (let start = 0; start < end; start += 1) {
        suffixes.add(`${parts.slice(start, end).join("/")}/`);
      }
    }
  }
  const missing: string[] = [];
  for (const file of expand(PATH_DOCS, root)) {
    for (const [index, line] of lines(file, root).entries()) {
      for (const [, span = ""] of line.matchAll(/`([^`\s]+)`/gu)) {
        if (!PATH.test(span) || suffixes.has(span)) {
          continue;
        }
        const isFolder = span.endsWith("/");
        if (isFolder && !topLevel.has(span.split("/")[0] ?? "")) {
          continue;
        }
        if (!isFolder && span.startsWith(".")) {
          continue;
        }
        missing.push(
          `${file}:${index + 1} names ${span}, which does not exist`,
        );
      }
    }
  }
  return missing;
}

/**
 * The number of folders directly under `packages/permdock/src` that
 * `source-map.mdc` states.
 */
export function sourceMapCountDrift(root: string): readonly string[] {
  const text = readFileSync(
    join(root, ".agents", "rules", "source-map.mdc"),
    "utf8",
  );
  const stated = /`packages\/permdock\/src` has (\d+) folders/u.exec(text)?.[1];
  const actual = readdirSync(join(root, "packages", "permdock", "src")).filter(
    (name) =>
      statSync(join(root, "packages", "permdock", "src", name)).isDirectory(),
  ).length;
  return String(actual) === stated
    ? []
    : [
        `.agents/rules/source-map.mdc says packages/permdock/src has ${stated ?? "no count of"} folders; it has ${actual}`,
      ];
}
