import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

/* oxlint-disable turbo/no-undeclared-env-vars -- a local CLI, not a Turbo task: reads PERMDOCK_POSTGRES_BIN and SELECT_BASE */
// Maps changed paths to owning workspaces, guides, examples, generated outputs, prerequisites and
// the fast local verification subset matching PR CI.
// Usage: node scripts/agent-check.ts [--plan] [--json] [paths...]
import type { SuiteSelection } from "./select-tests.ts";

import {
  AUTHZEN_FIXTURES_DIR,
  selectSuite,
  widensSuite,
} from "./select-tests.ts";

export interface PrerequisiteStatus {
  readonly name: string;
  readonly required: boolean;
  readonly ok: boolean;
  readonly hint: string;
}

export interface PlannedCheck {
  readonly label: string;
  readonly command: readonly string[];
}

export interface AgentCheckPlan {
  readonly paths: readonly string[];
  readonly widened: boolean;
  readonly widenReasons: readonly string[];
  readonly workspaces: readonly string[];
  readonly guides: readonly string[];
  readonly examples: readonly string[];
  readonly generatedOutputs: readonly string[];
  readonly unitSelection: SuiteSelection;
  readonly integrationSelection: SuiteSelection;
  readonly checks: readonly PlannedCheck[];
  readonly prerequisites: readonly PrerequisiteStatus[];
  readonly deferredCi: readonly string[];
}

const ROOT = path.resolve(import.meta.dirname, "..");

const ADAPTER_EXAMPLES: Readonly<Record<string, readonly string[]>> = {
  a2a: ["apps/examples/a2a-agent"],
  "ag-ui": ["apps/examples/ag-ui"],
  "ai-sdk": ["apps/examples/ai-sdk-agent"],
  astro: ["apps/examples/astro"],
  "better-auth": ["apps/examples/better-auth"],
  "better-supabase": [
    "apps/examples/next-better-supabase",
    "apps/examples/vite-better-supabase",
  ],
  "chat-sdk": ["apps/examples/chat-sdk"],
  "claude-agent": ["apps/examples/claude-agent"],
  clerk: ["apps/examples/clerk"],
  convex: ["apps/examples/convex"],
  drizzle: ["apps/examples/drizzle"],
  elysia: ["apps/examples/elysia"],
  eve: ["apps/examples/eve-agent"],
  express: ["apps/examples/express"],
  fastify: ["apps/examples/fastify"],
  h3: ["apps/examples/h3"],
  hono: ["apps/examples/hono"],
  mcp: ["apps/examples/mcp-server"],
  nest: ["apps/examples/nest"],
  next: ["apps/examples/next"],
  openai: ["apps/examples/openai-agent"],
  orpc: ["apps/examples/orpc"],
  pdp: ["apps/examples/authzen-pdp"],
  prisma: ["apps/examples/prisma"],
  react: ["apps/examples/react-vite", "apps/examples/vite-better-supabase"],
  "react-native": ["apps/examples/expo"],
  resend: ["apps/examples/resend"],
  scim: ["apps/examples/scim"],
  solid: ["apps/examples/solid"],
  "solid-start": ["apps/examples/solid-start"],
  supabase: ["apps/examples/supabase", "apps/examples/supabase-rls"],
  svelte: ["apps/examples/svelte"],
  sveltekit: ["apps/examples/sveltekit"],
  "tanstack-start": ["apps/examples/tanstack-start"],
  terminal: ["apps/examples/terminal"],
  trpc: ["apps/examples/trpc"],
  vue: ["apps/examples/vue"],
  webmcp: ["apps/examples/webmcp"],
  "workflow-sdk": ["apps/examples/workflow-sdk"],
};

const GUIDE_RULES: readonly (readonly [RegExp, readonly string[]])[] = [
  [
    /^packages\/permdock\/src\//u,
    [
      ".agents/rules/source-map.mdc",
      ".agents/rules/invariants.mdc",
      ".agents/rules/naming.mdc",
      ".agents/rules/change-checklist.mdc",
    ],
  ],
  [
    /^packages\/permdock\/src\/cli\//u,
    [".agents/rules/cli.mdc", ".agents/rules/naming-cli.mdc"],
  ],
  [
    /^packages\/permdock\/src\/(?:supabase|better-supabase|cli\/rls|cli\/sql)\//u,
    [".agents/rules/naming-supabase.mdc"],
  ],
  [
    /^packages\/permdock\/src\/(?:mcp|a2a|agent|ai-sdk|claude-agent|openai|eve)\//u,
    [".agents/rules/naming-adapters.mdc"],
  ],
  [/^(?:packages\/permdock\/tests|tests)\//u, [".agents/rules/testing.mdc"]],
  [
    /^(?:apps\/docs|apps\/marketing|packages\/ui)\//u,
    [
      ".agents/rules/docs.mdc",
      ".agents/rules/deployment.mdc",
      ".agents/rules/reui.mdc",
    ],
  ],
  [/^(?:scripts|\.github)\//u, ["docs/agents/commands.md"]],
];

const DEFERRED_CI: readonly string[] = [
  "typecheck:compat (TypeScript 5.9 and 6 matrix)",
  "test:runtimes (Bun, Deno and workerd)",
  "test:e2e (Playwright browser flows)",
  "runtime:perf, generate:perf, rls-bench, cli:startup",
  "check:publish and audit:high",
  "full unit coverage floor (90%, runs on main and ci:full PRs)",
];

function gitPaths(repoRoot: string): readonly string[] {
  const found = new Set<string>();
  try {
    const mergeBase = execFileSync(
      "git",
      ["merge-base", process.env["SELECT_BASE"] ?? "origin/main", "HEAD"],
      { cwd: repoRoot, encoding: "utf8" },
    ).trim();
    for (const line of execFileSync("git", ["diff", "--name-only", mergeBase], {
      cwd: repoRoot,
      encoding: "utf8",
    }).split("\n")) {
      if (line.trim() !== "") {
        found.add(line.trim());
      }
    }
  } catch {
    // Fall back to working-tree status when no merge-base exists.
  }
  const status = execFileSync("git", ["status", "--porcelain"], {
    cwd: repoRoot,
    encoding: "utf8",
  });
  for (const line of status.split("\n")) {
    const file = line.slice(3).trim();
    if (file === "") {
      continue;
    }
    const renamed = file.split(" -> ").at(-1) ?? file;
    found.add(renamed.replaceAll(/^"|"$/gu, ""));
  }
  return [...found].toSorted();
}

function readWorkspaceName(dir: string): string | null {
  const pkgPath = path.join(dir, "package.json");
  if (!existsSync(pkgPath)) {
    return null;
  }
  // SAFETY: workspace package.json is a repository manifest with a string name
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
    readonly name?: string;
  };
  return pkg.name ?? null;
}

function owningWorkspace(
  repoRoot: string,
  file: string,
): { readonly workspace: string; readonly known: boolean } {
  const parts = file.split("/");
  if (
    parts[0] === "apps" &&
    parts[1] === "examples" &&
    parts[2] !== undefined
  ) {
    const name = readWorkspaceName(
      path.join(repoRoot, "apps", "examples", parts[2]),
    );
    return {
      workspace: name ?? `apps/examples/${parts[2]}`,
      known: name !== null,
    };
  }
  if (
    (parts[0] === "packages" || parts[0] === "apps" || parts[0] === "tests") &&
    parts[1] !== undefined
  ) {
    const name = readWorkspaceName(path.join(repoRoot, parts[0], parts[1]));
    return {
      workspace: name ?? `${parts[0]}/${parts[1]}`,
      known: name !== null,
    };
  }
  const rootDirs = new Set(["scripts", "docs", ".agents", ".github"]);
  if (parts.length === 1 || rootDirs.has(parts[0] ?? "")) {
    return { workspace: "<root>", known: true };
  }
  return { workspace: "<root>", known: false };
}

function collectGuides(paths: readonly string[]): readonly string[] {
  const guides = new Set<string>([
    "AGENTS.md",
    ".agents/rules/architecture.mdc",
    ".agents/rules/writing.mdc",
  ]);
  for (const file of paths) {
    for (const [pattern, matched] of GUIDE_RULES) {
      if (pattern.test(file)) {
        for (const guide of matched) {
          guides.add(guide);
        }
      }
    }
  }
  return [...guides].toSorted();
}

function collectExamples(
  repoRoot: string,
  paths: readonly string[],
): readonly string[] {
  const examples = new Set<string>();
  const existingExamples = existsSync(path.join(repoRoot, "apps", "examples"))
    ? new Set(readdirSync(path.join(repoRoot, "apps", "examples")))
    : new Set<string>();

  for (const file of paths) {
    if (file.startsWith("apps/examples/")) {
      const name = file.split("/")[2];
      if (name !== undefined && existingExamples.has(name)) {
        examples.add(`apps/examples/${name}`);
      }
      continue;
    }
    if (file.startsWith("packages/permdock/src/")) {
      const area = file.slice("packages/permdock/src/".length).split("/")[0];
      for (const candidate of ADAPTER_EXAMPLES[area ?? ""] ?? []) {
        if (existsSync(path.join(repoRoot, candidate))) {
          examples.add(candidate);
        }
      }
    }
  }
  return [...examples].toSorted();
}

function collectGeneratedOutputs(paths: readonly string[]): readonly string[] {
  const outputs = new Set<string>();
  for (const file of paths) {
    if (file.startsWith("packages/permdock/src/")) {
      outputs.add("packages/permdock/dist/** (pnpm build)");
    }
    if (
      /^packages\/permdock\/src\/(?:cli|better-supabase|supabase)\//u.test(file)
    ) {
      outputs.add(
        "generated catalogs and SQL in apps/examples/* (pnpm gen:check)",
      );
    }
    if (
      file.startsWith("packages/permdock/schemas/openapi/") ||
      file === "scripts/fetch-openapi-schemas.ts"
    ) {
      outputs.add("packages/permdock/schemas/openapi/** (pnpm openapi:check)");
    }
  }
  return [...outputs].toSorted();
}

function checkDockerOrPostgres(repoRoot: string): boolean {
  const bin = process.env["PERMDOCK_POSTGRES_BIN"];
  if (bin !== undefined && bin !== "" && existsSync(bin)) {
    return true;
  }
  const probe = spawnSync("docker", ["info"], {
    cwd: repoRoot,
    stdio: "ignore",
    timeout: 5000,
  });
  return probe.status === 0;
}

interface AreaFlags {
  readonly touchesLibrary: boolean;
  readonly touchesScripts: boolean;
  readonly touchesDocsOrGuides: boolean;
  readonly touchesOpenapi: boolean;
  readonly touchesCliOrRls: boolean;
}

function areaFlagsOf(paths: readonly string[], widened: boolean): AreaFlags {
  const any = (rx: Readonly<RegExp>): boolean =>
    widened || paths.some((p) => rx.test(p));
  return {
    touchesLibrary: any(
      /^packages\/permdock\/(?:src\/|tests\/|package\.json$)/u,
    ),
    touchesScripts: any(
      /^(?:scripts\/|\.github\/|package\.json$|lefthook\.yml$|turbo\.json$)/u,
    ),
    touchesDocsOrGuides: any(
      /^(?:AGENTS\.md$|README\.md$|CONTRIBUTING\.md$|\.agents\/|docs\/|apps\/docs\/|packages\/permdock\/src\/cli\/doctor\/)/u,
    ),
    touchesOpenapi: any(
      /^(?:packages\/permdock\/schemas\/openapi\/|scripts\/fetch-openapi-schemas\.ts$)/u,
    ),
    touchesCliOrRls: any(
      /^packages\/permdock\/src\/(?:cli|better-supabase|supabase)\//u,
    ),
  };
}

function workspaceCheck(
  widened: boolean,
  workspaces: readonly string[],
): PlannedCheck | null {
  if (widened) {
    return {
      label: "affected lint + typecheck",
      command: ["pnpm", "run", "check"],
    };
  }
  const filters = workspaces.flatMap((ws) =>
    ws === "<root>" ? [] : ["--filter", ws],
  );
  if (filters.length === 0) {
    return null;
  }
  return {
    label: "workspace lint + typecheck",
    command: [
      "pnpm",
      "exec",
      "turbo",
      "run",
      "lint",
      "typecheck",
      ...filters,
      "--output-logs=errors-only",
    ],
  };
}

function selectStaticChecks(
  flags: AreaFlags,
  widened: boolean,
  workspaces: readonly string[],
): readonly PlannedCheck[] {
  const checks: PlannedCheck[] = [
    { label: "format:check", command: ["pnpm", "run", "format:check"] },
    { label: "boundaries", command: ["pnpm", "run", "boundaries"] },
    {
      label: "suppressions:check",
      command: ["pnpm", "run", "suppressions:check"],
    },
  ];
  if (flags.touchesScripts) {
    checks.push(
      { label: "lint:root", command: ["pnpm", "run", "lint:root"] },
      {
        label: "typecheck:tooling",
        command: ["pnpm", "run", "typecheck:tooling"],
      },
      { label: "test:scripts", command: ["pnpm", "run", "test:scripts"] },
    );
  }
  if (flags.touchesDocsOrGuides) {
    checks.push({
      label: "docs:drift",
      command: ["pnpm", "run", "docs:drift"],
    });
  }
  if (flags.touchesOpenapi) {
    checks.push({
      label: "openapi:check",
      command: ["pnpm", "run", "openapi:check"],
    });
  }
  const wsCheck = workspaceCheck(widened, workspaces);
  if (wsCheck !== null) {
    checks.push(wsCheck);
  }
  return checks;
}

function selectLibraryChecks(
  flags: AreaFlags,
  unitSelection: SuiteSelection,
): readonly PlannedCheck[] {
  const checks: PlannedCheck[] = [];
  if (flags.touchesLibrary) {
    checks.push({ label: "size", command: ["pnpm", "run", "size"] });
  }
  if (flags.touchesCliOrRls) {
    checks.push({ label: "gen:check", command: ["pnpm", "run", "gen:check"] });
  }
  if (unitSelection.full) {
    checks.push({
      label: "unit tests (full permdock suite)",
      command: [
        "pnpm",
        "--filter",
        "permdock",
        "exec",
        "vitest",
        "run",
        "--coverage.enabled=false",
      ],
    });
  } else if (unitSelection.files.length > 0) {
    checks.push({
      label: `unit tests (${String(unitSelection.files.length)} selected)`,
      command: [
        "pnpm",
        "--filter",
        "permdock",
        "exec",
        "vitest",
        "run",
        "--coverage.enabled=false",
        ...unitSelection.files,
      ],
    });
  }
  return checks;
}

function checkPrerequisites(input: {
  readonly repoRoot: string;
  readonly touchesLibrary: boolean;
  readonly unitSelection: SuiteSelection;
  readonly integrationSelection: SuiteSelection;
}): readonly PrerequisiteStatus[] {
  const { repoRoot, touchesLibrary, unitSelection, integrationSelection } =
    input;
  const distBuilt = existsSync(
    path.join(repoRoot, "packages", "permdock", "dist", "index.js"),
  );
  const authzenPresent = existsSync(path.join(repoRoot, AUTHZEN_FIXTURES_DIR));
  const needsDist = touchesLibrary || unitSelection.files.length > 0;
  const needsIntegration =
    integrationSelection.full || integrationSelection.files.length > 0;
  return [
    {
      name: "packages/permdock/dist",
      required: needsDist,
      ok: distBuilt,
      hint: "Run `pnpm build` before tests, `size` or `typecheck:entries`.",
    },
    {
      name: AUTHZEN_FIXTURES_DIR,
      required: unitSelection.needsAuthzenVectors,
      ok: authzenPresent,
      hint: "Run `pnpm run authzen:vectors` to fetch AuthZEN vector fixtures.",
    },
    {
      name: "Postgres (Docker or PERMDOCK_POSTGRES_BIN)",
      required: needsIntegration,
      ok: needsIntegration ? checkDockerOrPostgres(repoRoot) : true,
      hint: "Start Docker or set PERMDOCK_POSTGRES_BIN to run integration suites.",
    },
  ];
}

function resolveOwnership(
  repoRoot: string,
  paths: readonly string[],
): { readonly workspaces: readonly string[]; readonly widenReasons: string[] } {
  const workspacesSet = new Set<string>();
  const widenReasons: string[] = [];
  for (const file of paths) {
    const owned = owningWorkspace(repoRoot, file);
    workspacesSet.add(owned.workspace);
    if (!owned.known) {
      widenReasons.push(`${file} has no recognised workspace owner`);
    }
    if (widensSuite(file)) {
      widenReasons.push(`${file} is outside the module graph`);
    }
  }
  return { workspaces: [...workspacesSet].toSorted(), widenReasons };
}

function appendUnitWiden(
  reasons: readonly string[],
  unitSelection: SuiteSelection,
): readonly string[] {
  const reason = unitSelection.widenReason;
  if (
    !unitSelection.full ||
    reason === null ||
    reasons.some((item) => item.includes(reason))
  ) {
    return reasons;
  }
  return [...reasons, `${reason} widens the unit test suite`];
}

export function buildPlan(
  options: {
    readonly repoRoot?: string;
    readonly paths?: readonly string[];
    readonly explicitPaths?: boolean;
  } = {},
): AgentCheckPlan {
  const repoRoot = options.repoRoot ?? ROOT;
  const paths = (options.paths ?? gitPaths(repoRoot))
    .map((entry) => entry.replace(/^\.\//u, "").replaceAll("\\", "/"))
    .filter((entry) => entry !== "")
    .toSorted();
  const ownership = resolveOwnership(repoRoot, paths);
  const selOpts =
    options.explicitPaths === true
      ? { repoRoot, changedFiles: paths }
      : { repoRoot };
  const unitSelection = selectSuite("unit", selOpts);
  const integrationSelection = selectSuite("integration", selOpts);
  const widenReasons = appendUnitWiden(ownership.widenReasons, unitSelection);
  const widened = widenReasons.length > 0;
  const flags = areaFlagsOf(paths, widened);
  return {
    paths,
    widened,
    widenReasons,
    workspaces: ownership.workspaces,
    guides: collectGuides(paths),
    examples: collectExamples(repoRoot, paths),
    generatedOutputs: collectGeneratedOutputs(paths),
    unitSelection,
    integrationSelection,
    checks: [
      ...selectStaticChecks(flags, widened, ownership.workspaces),
      ...selectLibraryChecks(flags, unitSelection),
    ],
    prerequisites: checkPrerequisites({
      repoRoot,
      touchesLibrary: flags.touchesLibrary,
      unitSelection,
      integrationSelection,
    }),
    deferredCi: DEFERRED_CI,
  };
}

export function formatPlan(plan: AgentCheckPlan): string {
  const out: string[] = [
    `Changed paths (${String(plan.paths.length)}): ${plan.paths.length === 0 ? "none" : ""}`,
    ...plan.paths.map((file) => `  - ${file}`),
    `Owning workspaces: ${plan.workspaces.length === 0 ? "none" : plan.workspaces.join(", ")}`,
    plan.widened
      ? `Widened selection: yes (${plan.widenReasons.join("; ")})`
      : "Widened selection: no",
    "Relevant guides:",
    ...plan.guides.map((guide) => `  - ${guide}`),
    `Relevant examples: ${plan.examples.length === 0 ? "none" : plan.examples.join(", ")}`,
    `Generated outputs: ${plan.generatedOutputs.length === 0 ? "none" : plan.generatedOutputs.join("; ")}`,
    "Prerequisites:",
    ...plan.prerequisites.map((pre) => {
      const state = pre.ok
        ? "ok"
        : pre.required
          ? "MISSING (blocking)"
          : "absent (not needed)";
      return `  - ${pre.name}: ${state}${pre.ok ? "" : ` -- ${pre.hint}`}`;
    }),
    "Selected fast local checks:",
    ...plan.checks.map(
      (check) => `  - ${check.label}: ${check.command.join(" ")}`,
    ),
    "Deferred to CI:",
    ...plan.deferredCi.map((item) => `  - ${item}`),
  ];
  return `${out.join("\n")}\n`;
}

function runPlan(plan: AgentCheckPlan, repoRoot: string): number {
  const missing = plan.prerequisites.filter((pre) => pre.required && !pre.ok);
  if (missing.length > 0) {
    process.stderr.write(
      "Cannot pass agent:check with missing required prerequisites:\n",
    );
    for (const pre of missing) {
      process.stderr.write(`- ${pre.name}: ${pre.hint}\n`);
    }
    return 1;
  }
  for (const check of plan.checks) {
    const [bin, ...args] = check.command;
    if (bin === undefined) {
      continue;
    }
    process.stdout.write(`==> ${check.label}: ${check.command.join(" ")}\n`);
    const result = spawnSync(bin, args, { cwd: repoRoot, stdio: "inherit" });
    if ((result.status ?? 1) !== 0) {
      return result.status ?? 1;
    }
  }
  return 0;
}

function main(): number {
  const argv = process.argv.slice(2);
  const planOnly = argv.includes("--plan");
  const asJson = argv.includes("--json");
  const explicit = argv.filter((arg) => !arg.startsWith("--"));
  const plan = buildPlan({
    repoRoot: ROOT,
    ...(explicit.length > 0 ? { paths: explicit, explicitPaths: true } : {}),
  });

  if (asJson) {
    process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
  } else {
    process.stdout.write(formatPlan(plan));
  }

  return planOnly ? 0 : runPlan(plan, ROOT);
}

if (
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  process.exitCode = main();
}
