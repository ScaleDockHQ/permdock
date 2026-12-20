import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  globSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

/**
 * Authored byte ceiling for root `AGENTS.md`, excluding the Turbo managed
 * block.
 */
export const AGENT_MD_BUDGET_BYTES = 6144;

/**
 * Total byte ceiling for always-loaded agent guidance (authored `AGENTS.md`,
 * always-on rules, and any vendored skill `AGENTS.md` files).
 */
export const ALWAYS_LOADED_GUIDANCE_BUDGET_BYTES = 10_240;

/** The files agents read to learn the commands and paths of the repository. */
const AGENT_DOCS = [
  "AGENTS.md",
  "README.md",
  "CONTRIBUTING.md",
  ".agents/rules/*.mdc",
  "docs/agents/**/*.md",
  "apps/docs/content/docs/**/*.mdx",
] as const;

/** Files whose backticked paths, markdown links and scripts are checked. */
const PATH_DOCS = [
  "AGENTS.md",
  ".agents/rules/*.mdc",
  "docs/agents/**/*.md",
] as const;

/** The marker a probe script prints, so a run that reaches the script shows it. */
const MARKER = "permdock-script-reached";

/** The start marker Turborepo writes around its managed guidance block. */
const MANAGED_BEGIN = "<!-- BEGIN:turborepo-agent-rules -->";

/** Fallback heading marker when a test fixture omits the HTML comment wrapper. */
const MANAGED_HEADING = "# This is NOT the Turborepo you know";

function authoredText(text: string): string {
  const commentIndex = text.indexOf(MANAGED_BEGIN);
  if (commentIndex !== -1) {
    return text.slice(0, commentIndex);
  }
  const headingIndex = text.indexOf(MANAGED_HEADING);
  return headingIndex === -1 ? text : text.slice(0, headingIndex);
}

function lines(path: string, root: string): readonly string[] {
  const text = readFileSync(join(root, path), "utf8");
  return authoredText(text).split("\n");
}

function expand(patterns: readonly string[], root: string): readonly string[] {
  return patterns
    .flatMap((pattern) =>
      pattern.includes("*") ? globSync(pattern, { cwd: root }) : [pattern],
    )
    .filter((file) => existsSync(join(root, file)))
    .toSorted();
}

function rootScriptNames(root: string): ReadonlySet<string> {
  // SAFETY: the root package.json is the repository's own manifest
  const { scripts = {} } = JSON.parse(
    readFileSync(join(root, "package.json"), "utf8"),
  ) as { readonly scripts?: Readonly<Record<string, string>> };
  return new Set(Object.keys(scripts));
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
  const scripts = rootScriptNames(root);
  const builtins = pnpmBuiltins(help);
  return [...scripts].filter(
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
 * Relative markdown links in `AGENTS.md`, `.agents/rules` and `docs/agents`
 * whose target does not exist on disk.
 */
export function brokenLinkDrift(root: string): readonly string[] {
  const broken: string[] = [];
  for (const file of expand(PATH_DOCS, root)) {
    let inFence = false;
    for (const [index, line] of lines(file, root).entries()) {
      if (line.trimStart().startsWith("```")) {
        inFence = !inFence;
        continue;
      }
      if (inFence) {
        continue;
      }
      for (const [, raw = ""] of line.matchAll(/\[[^\]]+\]\(([^)\s]+)\)/gu)) {
        if (
          raw.startsWith("http://") ||
          raw.startsWith("https://") ||
          raw.startsWith("mailto:") ||
          raw.startsWith("#") ||
          raw.startsWith("/")
        ) {
          continue;
        }
        const target = raw.split(/[?#]/u)[0] ?? "";
        if (target === "") {
          continue;
        }
        const resolved = resolve(dirname(join(root, file)), target);
        if (!existsSync(resolved)) {
          broken.push(
            `${file}:${index + 1} links to ${raw}, which does not exist`,
          );
        }
      }
    }
  }
  return broken;
}

/**
 * `pnpm run <script>` invocations in `AGENTS.md`, `.agents/rules` and
 * `docs/agents` that name a script absent from root `package.json`.
 */
export function unknownScriptDrift(root: string): readonly string[] {
  const scripts = rootScriptNames(root);
  const unknown: string[] = [];
  for (const file of expand(PATH_DOCS, root)) {
    for (const [index, line] of lines(file, root).entries()) {
      for (const [, name = ""] of line.matchAll(
        /\bpnpm\s+run\s+([a-z][\w:-]*)(?![\w:-])/gu,
      )) {
        if (!scripts.has(name)) {
          unknown.push(
            `${file}:${index + 1} documents pnpm run ${name}, which is not in root package.json scripts`,
          );
        }
      }
    }
  }
  return unknown;
}

/** Authored bytes of root `AGENTS.md`, excluding the Turbo managed block. */
export function agentsMdAuthoredBytes(root: string): number {
  const text = readFileSync(join(root, "AGENTS.md"), "utf8");
  return Buffer.byteLength(authoredText(text), "utf8");
}

/**
 * Fails when authored `AGENTS.md` text exceeds the 6 KiB default-context
 * budget.
 */
export function agentsBudgetDrift(
  root: string,
  budgetBytes = AGENT_MD_BUDGET_BYTES,
): readonly string[] {
  const bytes = agentsMdAuthoredBytes(root);
  return bytes <= budgetBytes
    ? []
    : [
        `AGENTS.md authored text is ${String(bytes)} bytes, over the ${String(budgetBytes)}-byte budget (excluding the Turbo managed block)`,
      ];
}

export interface GuidanceEntry {
  readonly file: string;
  readonly bytes: number;
}

export interface AlwaysLoadedGuidanceReport {
  readonly agentsMdAuthoredBytes: number;
  readonly alwaysApplyRules: readonly GuidanceEntry[];
  readonly alwaysApplyRuleBytes: number;
  readonly vendoredSkillAgentsFiles: readonly GuidanceEntry[];
  readonly vendoredSkillAgentsBytes: number;
  readonly totalBytes: number;
}

function isAlwaysApplyRule(text: string): boolean {
  const match = /^---\r?\n([\s\S]*?)\r?\n---/u.exec(text);
  if (match?.[1] === undefined) {
    return false;
  }
  return /^alwaysApply:\s*true\s*$/mu.test(match[1]);
}

/**
 * Measures every default-loaded guidance file: authored `AGENTS.md`, always-on
 * rule files under `.agents/rules`, and any vendored skill `AGENTS.md` files
 * under `.agents/skills`.
 */
export function alwaysLoadedGuidanceReport(
  root: string,
): AlwaysLoadedGuidanceReport {
  const agentsBytes = agentsMdAuthoredBytes(root);
  const alwaysApplyRules: GuidanceEntry[] = [];
  for (const file of expand([".agents/rules/*.mdc"], root)) {
    const text = readFileSync(join(root, file), "utf8");
    if (isAlwaysApplyRule(text)) {
      alwaysApplyRules.push({ file, bytes: Buffer.byteLength(text, "utf8") });
    }
  }
  const alwaysApplyRuleBytes = alwaysApplyRules.reduce(
    (sum, item) => sum + item.bytes,
    0,
  );
  const vendoredSkillAgentsFiles: GuidanceEntry[] = [];
  for (const file of expand([".agents/skills/**/AGENTS.md"], root)) {
    const text = readFileSync(join(root, file), "utf8");
    vendoredSkillAgentsFiles.push({
      file,
      bytes: Buffer.byteLength(text, "utf8"),
    });
  }
  const vendoredSkillAgentsBytes = vendoredSkillAgentsFiles.reduce(
    (sum, item) => sum + item.bytes,
    0,
  );
  return {
    agentsMdAuthoredBytes: agentsBytes,
    alwaysApplyRules,
    alwaysApplyRuleBytes,
    vendoredSkillAgentsFiles,
    vendoredSkillAgentsBytes,
    totalBytes: agentsBytes + alwaysApplyRuleBytes + vendoredSkillAgentsBytes,
  };
}

/**
 * Fails when any vendored skill ships an `AGENTS.md` file, which Cursor
 * auto-loads by default.
 */
export function vendoredSkillAgentsDrift(root: string): readonly string[] {
  return expand([".agents/skills/**/AGENTS.md"], root).map(
    (file) =>
      `${file} auto-loads in Cursor; rename it to FULL_GUIDE.md and update its SKILL.md link`,
  );
}

/** Fails when total always-loaded guidance exceeds the 10 KiB ceiling. */
export function alwaysLoadedBudgetDrift(
  root: string,
  budgetBytes = ALWAYS_LOADED_GUIDANCE_BUDGET_BYTES,
): readonly string[] {
  const report = alwaysLoadedGuidanceReport(root);
  return report.totalBytes <= budgetBytes
    ? []
    : [
        `always-loaded guidance is ${String(report.totalBytes)} bytes, over the ${String(budgetBytes)}-byte budget (AGENTS.md ${String(report.agentsMdAuthoredBytes)}, always-on rules ${String(report.alwaysApplyRuleBytes)}, vendored skill AGENTS.md ${String(report.vendoredSkillAgentsBytes)})`,
      ];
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
