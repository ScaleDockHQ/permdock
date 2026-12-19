import type {
  AppPeerResolutionSource,
  SupabaseSqlToolInfo,
} from "../shared/app-peer.ts";
import type { DoctorFinding, DoctorInput } from "../shared/doctor-types.ts";

import { isRecord } from "../../core/compact.ts";
import { rel, sqlFiles } from "../files.ts";
import {
  formatSupabaseSqlTools,
  importPeerFromApp,
  inspectSupabaseSqlTools,
} from "../shared/app-peer.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import { filesOf } from "../shared/doctor-files.ts";
import { supabaseConfig } from "../supabase-config.ts";
import { resolveSchemas } from "../supabase-schemas.ts";

export const PG_PARSER = "@supabase/pg-parser";
const DEFAULT_PG_MAJOR = 17;

export type PgParserParseResult = {
  readonly tree?: unknown;
  readonly error?:
    | {
        readonly message: string;
        readonly position: number;
        readonly type?: string | undefined;
      }
    | undefined;
};

export type PgParserInstance = {
  readonly parse: (sql: string) => Promise<PgParserParseResult>;
};

export type PgParserModule = {
  readonly PgParser: new (options?: {
    readonly version?: number;
  }) => PgParserInstance;
  readonly getSupportedVersions?: () => readonly number[];
  readonly isSupportedVersion?: (version: number) => boolean;
};

export type LoadedPgParser = {
  readonly module: PgParserModule;
  readonly version?: string;
  readonly source: AppPeerResolutionSource;
};

export type Pd172Options = {
  readonly loadParser?: (cwd: string) => Promise<LoadedPgParser | undefined>;
  readonly inspectTools?: (cwd: string) => readonly SupabaseSqlToolInfo[];
};

function isPgParserModule(value: unknown): value is PgParserModule {
  return isRecord(value) && typeof value["PgParser"] === "function";
}

/**
 * Converts a 0-based Unicode code-point offset (as `@supabase/pg-parser`
 * reports from PostgreSQL's `cursorpos`) into 1-based line and column numbers.
 * Iterating by code points keeps positions exact past surrogate pairs such as
 * emoji or astral characters.
 */
export function unicodeLineAndColumn(
  sql: string,
  codePointOffset: number,
): { readonly line: number; readonly column: number } {
  const limit = Math.max(0, codePointOffset);
  let line = 1;
  let column = 1;
  let seen = 0;
  for (const ch of sql) {
    if (seen >= limit) {
      break;
    }
    seen += 1;
    if (ch === "\n") {
      line += 1;
      column = 1;
    } else if (ch !== "\r") {
      column += 1;
    }
  }
  return { line, column };
}

function projectSqlFiles(input: DoctorInput): readonly string[] {
  const schemas = resolveSchemas(input.cwd, input.config);
  if (schemas.mode === "pg-delta") {
    const schemaFiles = sqlFiles(input.cwd, [schemas.schemaDir]);
    if (schemaFiles.length > 0) {
      return schemaFiles;
    }
  }
  return sqlFiles(input.cwd, [...MIGRATION_DIRS]);
}

async function defaultLoadParser(
  cwd: string,
): Promise<LoadedPgParser | undefined> {
  const loaded = await importPeerFromApp(cwd, PG_PARSER);
  if (loaded === undefined || !isPgParserModule(loaded.module)) {
    return undefined;
  }
  return {
    module: loaded.module,
    source: loaded.source,
    ...(loaded.version === undefined ? {} : { version: loaded.version }),
  };
}

/**
 * PD172: parses the project's SQL files with optional `@supabase/pg-parser` at
 * `db.major_version` from the Supabase config (default 17). Missing
 * `@supabase/pg-parser` or an unsupported grammar version (such as PostgreSQL
 * 18 when the parser supports 15..17) is reported as `skipped` rather than
 * certifying against a different grammar; PermDock keeps its built-in
 * PostgreSQL 18 parser for SQL rewrites.
 */
export async function pd172(
  input: DoctorInput,
  options: Pd172Options = {},
): Promise<readonly DoctorFinding[]> {
  const files = projectSqlFiles(input);
  if (files.length === 0) {
    return [];
  }
  const majorVersion =
    supabaseConfig(input.cwd).majorVersion ?? DEFAULT_PG_MAJOR;
  const tools = (options.inspectTools ?? inspectSupabaseSqlTools)(input.cwd);
  const loaded = await (options.loadParser ?? defaultLoadParser)(input.cwd);
  if (loaded === undefined) {
    const missingHints = tools
      .filter((tool) => !tool.installed)
      .map((tool) => tool.installHint);
    const parserHint =
      tools.find((tool) => tool.name === PG_PARSER)?.installHint ??
      `pnpm add -D ${PG_PARSER}@0.1.7`;
    const hints = missingHints.includes(parserHint)
      ? missingHints
      : [parserHint, ...missingHints];
    return [
      {
        code: "PD172",
        severity: "info",
        target: "pg-parser:skipped",
        message: `skipped: ${PG_PARSER} is not installed, so doctor did not check SQL against PostgreSQL ${String(majorVersion)} grammar (${formatSupabaseSqlTools(tools)})`,
        fix: `install pinned tools (${hints.join(" && ")}) or install better-supabase`,
      },
    ];
  }
  const supported = loaded.module.getSupportedVersions?.() ?? [15, 16, 17];
  const isSupported =
    loaded.module.isSupportedVersion?.(majorVersion) ??
    supported.includes(majorVersion);
  if (!isSupported) {
    const fallbackGrammar = supported.at(-1) ?? DEFAULT_PG_MAJOR;
    return [
      {
        code: "PD172",
        severity: "info",
        target: `pg-parser:skipped:pg${String(majorVersion)}`,
        message: `skipped: ${PG_PARSER} ${loaded.version ?? "unknown"} (from ${loaded.source}) supports PostgreSQL ${supported.join(", ")}, not db.major_version = ${String(majorVersion)}; PermDock will not certify PostgreSQL ${String(majorVersion)} with grammar ${String(fallbackGrammar)} (${formatSupabaseSqlTools(tools)})`,
        fix: `upgrade ${PG_PARSER} once it ships PostgreSQL ${String(majorVersion)} grammar support; PermDock keeps its built-in PostgreSQL 18 parser for SQL rewrites`,
      },
    ];
  }
  const parser = new loaded.module.PgParser({ version: majorVersion });
  const read = filesOf(input);
  const findings: DoctorFinding[] = [];
  for (const file of files) {
    const text = read.read(file);
    const parsed = await parser.parse(text);
    if (parsed.error !== undefined) {
      const { line, column } = unicodeLineAndColumn(
        text,
        parsed.error.position,
      );
      const filePath = rel(input.cwd, file);
      findings.push({
        code: "PD172",
        severity: "error",
        target: `${filePath}:${String(line)}:${String(column)}`,
        message: `pg-parser (PostgreSQL ${String(majorVersion)}, ${PG_PARSER}@${loaded.version ?? "unknown"} from ${loaded.source}): ${filePath}:${String(line)}:${String(column)}: ${parsed.error.message}`,
        fix: `fix the SQL syntax error for PostgreSQL ${String(majorVersion)} in ${filePath}`,
      });
    }
  }
  return findings;
}
