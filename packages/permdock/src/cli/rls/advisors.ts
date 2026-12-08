import type { Agent } from "package-manager-detector";

import { spawn } from "node:child_process";
import { delimiter, join } from "node:path";

import type { CommandResult } from "../core/result.ts";
import type { SqlConnect } from "../pg.ts";

import { nonEmptyOr } from "../core/output.ts";
import { addLine, packageManagerOf } from "../core/peer.ts";
import { grantCallLines, grantCalls } from "./grant-calls.ts";

type ExecResult = {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly error?: Error;
};

/** Runs a program to completion; `error` is set when it could not start. */
export type CliExec = (
  command: string,
  args: readonly string[],
  options: {
    readonly cwd: string;
    readonly env: Readonly<Record<string, string | undefined>>;
    readonly signal?: AbortSignal;
  },
) => ExecResult | Promise<ExecResult>;

/** The PermDock doctor check that reports the same problem in migrations. */
const ADVISOR_CODES: Readonly<Record<string, `PD${string}`>> = {
  function_search_path_mutable: "PD048",
  auth_rls_initplan: "PD051",
  multiple_permissive_policies: "PD104",
  unindexed_foreign_keys: "PD053",
  rls_disabled_in_public: "PD050",
  security_definer_view: "PD022",
  anon_security_definer_function_executable: "PD049",
  authenticated_security_definer_function_executable: "PD046",
  anon_dynamic_sql_function_executable: "PD140",
  authenticated_dynamic_sql_function_executable: "PD140",
};

export type AdvisorFinding = {
  readonly name: string;
  readonly level: string;
  readonly detail: string;
  readonly remediation: string;
  readonly cacheKey: string;
  readonly code?: `PD${string}`;
};

const defaultExec: CliExec = (command, args, options) =>
  new Promise((resolve) => {
    const child = spawn(command, [...args], {
      cwd: options.cwd,
      env: options.env,
      stdio: ["ignore", "pipe", "pipe"],
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.once("error", (error) => {
      resolve({ status: null, stdout, stderr, error });
    });
    child.once("close", (status) => {
      resolve({ status, stdout, stderr });
    });
  });

function text(value: unknown, key: string): string {
  const field =
    typeof value === "object" && value !== null
      ? Reflect.get(value, key)
      : undefined;
  return typeof field === "string" ? field : "";
}

function findingsOf(value: unknown): readonly AdvisorFinding[] | undefined {
  const results =
    typeof value === "object" && value !== null
      ? Reflect.get(value, "results")
      : undefined;
  if (!Array.isArray(results)) {
    return undefined;
  }
  return results.map((row: unknown): AdvisorFinding => {
    const name = text(row, "name");
    const finding = {
      name,
      level: text(row, "level"),
      detail: text(row, "detail"),
      remediation: text(row, "remediation"),
      cacheKey: text(row, "cacheKey"),
    };
    return withCode(finding);
  });
}

function installHint(agent: Agent | undefined): string {
  return `rls verify --advisors runs the Supabase CLI: install it with ${addLine(agent, ["supabase"], { dev: true })} (or brew install supabase/tap/supabase)`;
}

const ADVISOR_TYPES = ["security", "performance"] as const;

/**
 * splinter 0005 counts scans since the last statistics reset, so it also lists
 * an index that is the only cover of a foreign key or a policy column.
 */
const UNUSED_INDEX_NOTE =
  "Keep it when it is the only index that covers a foreign key (PD053) or a policy's tenant column (PD147): unused counts scans since the last statistics reset.";
type AdvisorType = (typeof ADVISOR_TYPES)[number];

/** `supabase issues` severities as the `db advisors` levels. */
const ISSUE_LEVELS: Readonly<Record<string, string>> = {
  critical: "ERROR",
  warning: "WARN",
  info: "INFO",
};

function withCode(finding: AdvisorFinding): AdvisorFinding {
  const code = ADVISOR_CODES[finding.name];
  return code === undefined ? finding : { ...finding, code };
}

/**
 * The rows of a `supabase issues --output-format json` document, one per
 * affected object, or `undefined` when `value` is not one.
 */
function issuesOf(value: unknown): readonly AdvisorFinding[] | undefined {
  const issues =
    typeof value === "object" && value !== null
      ? Reflect.get(value, "issues")
      : undefined;
  if (!Array.isArray(issues)) {
    return undefined;
  }
  return issues.flatMap((issue: unknown) => {
    const affected =
      typeof issue === "object" && issue !== null
        ? Reflect.get(issue, "affected")
        : undefined;
    return (Array.isArray(affected) ? affected : []).map(
      (row: unknown): AdvisorFinding =>
        withCode({
          name: text(issue, "id"),
          level: ISSUE_LEVELS[text(row, "severity")] ?? "",
          detail: text(row, "detail"),
          remediation: text(row, "remediation"),
          cacheKey: text(row, "id"),
        }),
    );
  });
}

/** The categories `supabase issues` reports it could not check. */
function unavailable(value: unknown): readonly string[] {
  const checks =
    typeof value === "object" && value !== null
      ? Reflect.get(value, "checks")
      : undefined;
  return (Array.isArray(checks) ? checks : [])
    .filter((check: unknown) => text(check, "status") !== "complete")
    .map((check: unknown) => text(check, "type"));
}

function errorMessage(parsed: unknown): string | undefined {
  const error =
    typeof parsed === "object" && parsed !== null
      ? Reflect.get(parsed, "error")
      : undefined;
  if (error === undefined) {
    return undefined;
  }
  return [text(error, "message"), text(error, "suggestion")]
    .filter((part) => part !== "")
    .join(" ");
}

function parseJson(stdout: string): unknown {
  try {
    return JSON.parse(stdout);
  } catch {
    return undefined;
  }
}

type TypeRun =
  | { readonly rows: readonly AdvisorFinding[] }
  | { readonly code: 2; readonly output: string };

/**
 * One advisor type. Supabase CLI 3.5.0 deprecates `db advisors` for `supabase
 * issues`, which reports the same splinter lints per affected object; a CLI
 * that does not print an `issues` document (one older than `issues`) gets `db
 * advisors`. Remove the fallback when the declared Supabase CLI floor ships
 * `issues` everywhere and `db advisors` is removed.
 */
async function runType(
  type: AdvisorType,
  run: (args: readonly string[]) => Promise<ExecResult>,
  target: readonly string[],
): Promise<TypeRun | { readonly missing: true }> {
  const issues = await run([
    "issues",
    ...target,
    "--type",
    type,
    "--output-format",
    "json",
  ]);
  if (issues.error !== undefined) {
    return { missing: true };
  }
  const document = parseJson(issues.stdout);
  const issueRows = issuesOf(document);
  if (issueRows !== undefined) {
    const gaps = unavailable(document);
    return gaps.length === 0
      ? { rows: issueRows }
      : {
          code: 2,
          output: `supabase issues could not check ${gaps.join(", ")}`,
        };
  }
  const issueError = errorMessage(document);
  if (issueError !== undefined) {
    return { code: 2, output: `supabase issues failed: ${issueError}` };
  }
  const result = await run([
    "db",
    "advisors",
    ...target,
    "--type",
    type,
    "--output-format",
    "json",
  ]);
  if (result.error !== undefined) {
    return { missing: true };
  }
  const parsed = parseJson(result.stdout);
  const rows = findingsOf(parsed);
  if (rows !== undefined) {
    return { rows };
  }
  const message = errorMessage(parsed) ?? "";
  return {
    code: 2,
    output: `supabase db advisors failed: ${message === "" ? nonEmptyOr(result.stderr.trim(), `exit ${String(result.status)}`) : message}`,
  };
}

/**
 * `supabase issues --type security` and `--type performance` (or `supabase db
 * advisors` on a CLI without `issues`) against `--remote=<url>` or the local
 * stack, from the project's `node_modules/.bin` first, then `PATH`. Exit 1 on a
 * WARN or ERROR row, 2 when the CLI is missing or fails.
 */
export async function runRlsAdvisors(input: {
  readonly cwd: string;
  readonly db?: string;
  readonly json: boolean;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly exec?: CliExec;
  readonly signal?: AbortSignal;
  /**
   * With `db`, also reads executions per permission key from
   * `pg_stat_statements`.
   */
  readonly grantCalls?: SqlConnect;
}): Promise<CommandResult> {
  const exec = input.exec ?? defaultExec;
  const bin = join(input.cwd, "node_modules", ".bin");
  const path = input.env["PATH"];
  const run = (args: readonly string[]): Promise<ExecResult> =>
    Promise.resolve(
      exec("supabase", args, {
        cwd: input.cwd,
        env: {
          ...input.env,
          PATH: path === undefined ? bin : `${bin}${delimiter}${path}`,
        },
        ...(input.signal === undefined ? {} : { signal: input.signal }),
      }),
    );
  // Supabase CLI 3.0 made the local stack the default target and deprecated
  // `--local` and `--db-url`; v4 removes both for `--remote`.
  const target = input.db === undefined ? [] : [`--remote=${input.db}`];
  const findings: AdvisorFinding[] = [];
  const seen = new Set<string>();
  for (const type of ADVISOR_TYPES) {
    const outcome = await runType(type, run, target);
    if ("missing" in outcome) {
      return {
        code: 2,
        output: installHint(await packageManagerOf(input.cwd)),
      };
    }
    if ("code" in outcome) {
      return outcome;
    }
    for (const row of outcome.rows) {
      // A lint can appear under both types; its cache key names it once.
      const key = `${row.cacheKey}\u0000${row.name}\u0000${row.detail}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push(row);
      }
    }
  }
  let calls: Awaited<ReturnType<typeof grantCalls>> | undefined;
  if (input.grantCalls !== undefined && input.db !== undefined) {
    const client = await input.grantCalls(input.db);
    try {
      calls = await grantCalls(client);
    } finally {
      await client.end();
    }
  }
  const failing = findings.filter(
    (finding) => finding.level === "WARN" || finding.level === "ERROR",
  );
  const code = failing.length > 0 ? 1 : 0;
  if (input.json) {
    return {
      code,
      output: JSON.stringify(
        {
          findings,
          errors: findings.filter((finding) => finding.level === "ERROR")
            .length,
          warnings: findings.filter((finding) => finding.level === "WARN")
            .length,
          ...(calls === undefined ? {} : { grantCalls: calls }),
        },
        null,
        2,
      ),
    };
  }
  const callLines = calls === undefined ? [] : grantCallLines(calls);
  if (findings.length === 0) {
    return {
      code,
      output: [
        "Supabase advisors: no security or performance findings",
        ...callLines,
      ].join("\n"),
    };
  }
  const lines = findings.map(
    (finding) =>
      `${finding.level} ${finding.name}${finding.code === undefined ? "" : ` (${finding.code})`}: ${finding.detail}\n  ${finding.remediation}${finding.name === "unused_index" ? `\n  ${UNUSED_INDEX_NOTE}` : ""}`,
  );
  return {
    code,
    output: `${lines.join("\n")}\n\n${String(failing.length)} finding(s) at WARN or above${callLines.length === 0 ? "" : `\n\n${callLines.join("\n")}`}`,
  };
}
