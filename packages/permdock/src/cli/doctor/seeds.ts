import type {
  DoctorFiles,
  DoctorFinding,
  DoctorInput,
} from "../shared/doctor-types.ts";
import type { PermDockConfig } from "../types.ts";

import { PERMDOCK_SCHEMA } from "../../supabase/sources.ts";
import { isSeedDelta } from "../core/seed-delta.ts";
import { rel, sqlFiles } from "../files.ts";
import { buildContext } from "../rls/generate-context.ts";
import { generateOptions, isRefusal } from "../rls/generate-options.ts";
import { inheritTargets } from "../rls/rows.ts";
import { MIGRATION_DIRS } from "../shared/constants.ts";
import { filesOf } from "../shared/doctor-files.ts";
import { compileGrants } from "../sql/compile.ts";
import { tableKey } from "../sql/deciding-columns.ts";
import { POLICY_BUNDLE_TABLE, policyBundle } from "../sql/policy-bundle.ts";
import { group, sqlStatements } from "../sql/statements.ts";
import { tableNames } from "../sql/tables.ts";
import { policyOf } from "./inputs.ts";

const SEED_INSERT =
  /^insert\s+into\s+((?:"[^"]+"|\w+)(?:\.(?:"[^"]+"|\w+))?)\s*\(\s*role\s*,\s*permission\s*,\s*grant_key\s*,\s*scope\s*,\s*effect\s*\)\s*values\s*([\s\S]*?)\s*on\s+conflict\b/iu;
const SEED_CLEAR =
  /^delete\s+from\s+((?:"[^"]+"|\w+)(?:\.(?:"[^"]+"|\w+))?)\s*$/iu;
const LITERAL = String.raw`'((?:[^']|'')*)'`;
const SEED_ROW = new RegExp(
  String.raw`\(\s*${LITERAL}\s*,\s*${LITERAL}\s*,\s*${LITERAL}\s*,\s*${LITERAL}\s*,\s*${LITERAL}\s*\)`,
  "gu",
);

const SEED_VIEW =
  /^create\s+(?:or\s+replace\s+)?view\s+((?:"[^"]+"|\w+)(?:\.(?:"[^"]+"|\w+))?)\s*\([^)]*\)\s*with\s*\([^)]*\)\s*as\s+([\s\S]*)$/iu;
const SEED_FUNCTION =
  /^create\s+(?:or\s+replace\s+)?function\s+(?:"[^"]+"|\w+)\.(?:"seed"|seed)\s*\(\s*\)[\s\S]*?\$(\w*)\$([\s\S]*)\$\1\$/iu;

const BUNDLE_HASH = /\bhash\s*=\s*'(sha-256:[\w-]+)'/u;

type Seeded = {
  readonly file: string;
  readonly rows: ReadonlySet<string>;
  /** `rls.staticGrants: 'ref'`: the policy bundle hash the view pins. */
  readonly bundle?: string;
};

function rowKey(values: readonly string[]): string {
  return values.join(" ");
}

/**
 * The statements of a file, with the body of `<schema>.seed()` (`rls.seeds:
 * 'function'`) in place of its `create function`.
 */
function seedStatements(sql: string): readonly { readonly text: string }[] {
  return sqlStatements(sql).flatMap((statement) => {
    const fn = SEED_FUNCTION.exec(statement.text);
    return fn === null ? [statement] : sqlStatements(group(fn, 2));
  });
}

/** `(role, grant_key, scope)`, the conflict key of a `role_permissions` row. */
function conflictKey(row: string): string {
  const [role = "", , grantKey = "", scope = ""] = row.split(" ");
  return rowKey([role, grantKey, scope]);
}

const DELTA_DELETE =
  /^delete\s+from\s+((?:"[^"]+"|\w+)(?:\.(?:"[^"]+"|\w+))?)\s+where\s+\(\s*role\s*,\s*grant_key\s*,\s*scope\s*\)\s+in\s*\(\s*values\s*([\s\S]*)\)\s*$/iu;
const KEY_ROW = new RegExp(
  String.raw`\(\s*${LITERAL}\s*,\s*${LITERAL}\s*,\s*${LITERAL}\s*\)`,
  "gu",
);

function unescaped(values: readonly string[]): readonly string[] {
  return values.map((value) => value.replaceAll("''", "'"));
}

/**
 * The rows the migrations leave in `table`, in migration order: a full seed or
 * a clear replaces them, and a seeds delta migration (`seedDeltaSql`, marked on
 * its second line) upserts its rows on `(role, grant_key, scope)` and deletes
 * the keys it lists. `file` is the last migration that changed them.
 */
function lastSeed(
  files: DoctorFiles,
  cwd: string,
  config: PermDockConfig,
  table: string,
): Seeded | undefined {
  let seeded: Seeded | undefined;
  let rows = new Map<string, string>();
  for (const file of sqlFiles(
    cwd,
    config.doctor?.migrations ?? MIGRATION_DIRS,
  )) {
    const source = files.read(file);
    const delta = isSeedDelta(source);
    for (const { text } of seedStatements(source)) {
      const insert = SEED_INSERT.exec(text) ?? SEED_VIEW.exec(text);
      if (insert !== null && tableKey(group(insert, 1)) === table) {
        const body = group(insert, 2);
        if (body.includes(POLICY_BUNDLE_TABLE)) {
          const pinned = BUNDLE_HASH.exec(body);
          rows = new Map();
          seeded = {
            file: rel(cwd, file),
            rows: new Set(),
            bundle: pinned === null ? "" : group(pinned, 1),
          };
          continue;
        }
        if (!delta) {
          rows = new Map();
        }
        for (const row of body.matchAll(SEED_ROW)) {
          const key = rowKey(unescaped(row.slice(1, 6)));
          rows.set(conflictKey(key), key);
        }
        seeded = { file: rel(cwd, file), rows: new Set(rows.values()) };
        continue;
      }
      const removed = DELTA_DELETE.exec(text);
      if (removed !== null && tableKey(group(removed, 1)) === table) {
        for (const key of group(removed, 2).matchAll(KEY_ROW)) {
          rows.delete(rowKey(unescaped(key.slice(1, 4))));
        }
        seeded = { file: rel(cwd, file), rows: new Set(rows.values()) };
        continue;
      }
      const clear = SEED_CLEAR.exec(text);
      if (clear !== null && tableKey(group(clear, 1)) === table) {
        rows = new Map();
        seeded = { file: rel(cwd, file), rows: new Set() };
      }
    }
  }
  return seeded;
}

/** The first three rows, as `(role permission grant_key scope effect)`. */
function sample(rows: readonly string[]): string {
  return rows
    .slice(0, 3)
    .map((row) => `(${row})`)
    .join(", ");
}

/**
 * PD054: the `role_permissions` rows the migrations seed last are not the rows
 * the policy compiles to, so the helpers answer from a stale policy.
 */
export async function pd054(
  input: DoctorInput,
): Promise<readonly DoctorFinding[]> {
  const { cwd, config } = input;
  const rls = config.rls;
  if (
    config.policy === undefined ||
    (rls === undefined && config.supabase === undefined)
  ) {
    return [];
  }
  const schema = rls?.schema ?? rls?.rbac?.schema ?? PERMDOCK_SCHEMA;
  const seeded = lastSeed(
    filesOf(input),
    cwd,
    config,
    `${schema}.role_permissions`,
  );
  if (seeded === undefined) {
    return [];
  }
  const policy = await policyOf(input);
  if (policy === undefined) {
    return [];
  }
  const generate = {
    cwd,
    config,
    target: "sql",
    dialect: rls?.dialect ?? "supabase",
    rbac: false,
    check: false,
    skipClosures: true,
    inlineFunctions: false,
    io: { stdout: () => undefined, stderr: () => undefined },
  } as const;
  let expected: ReadonlySet<string>;
  let hash: string;
  try {
    const options = generateOptions(generate);
    const built = isRefusal(options)
      ? options
      : buildContext(generate, policy, options);
    if (isRefusal(built)) {
      return [];
    }
    const rows = compileGrants(
      policy,
      built.ctx,
      tableNames(rls?.tables),
      [],
      true,
      rls?.rowHelpers !== undefined || inheritTargets(policy).length > 0,
    ).rolePermissions;
    expected = new Set(
      rows.map((row) =>
        rowKey([row.role, row.permission, row.grantKey, row.scope, row.effect]),
      ),
    );
    hash = policyBundle(rows).hash;
  } catch {
    return [];
  }
  if (seeded.bundle !== undefined) {
    return seeded.bundle === hash
      ? []
      : [
          {
            code: "PD054",
            severity: "warning",
            message: `${seeded.file} pins ${schema}.role_permissions to the policy bundle ${seeded.bundle === "" ? "(none)" : seeded.bundle}, but the policy compiles to ${hash}`,
            fix: "run permdock generate --only rls and permdock policy bundle, and apply both",
          },
        ];
  }
  const missing = [...expected].filter((row) => !seeded.rows.has(row));
  const stale = [...seeded.rows].filter((row) => !expected.has(row));
  if (missing.length === 0 && stale.length === 0) {
    return [];
  }
  const parts = [
    ...(missing.length === 0
      ? []
      : [`${String(missing.length)} missing, such as ${sample(missing)}`]),
    ...(stale.length === 0
      ? []
      : [`${String(stale.length)} stale, such as ${sample(stale)}`]),
  ];
  return [
    {
      code: "PD054",
      severity: "warning",
      message: `${seeded.file} seeds ${schema}.role_permissions with rows the policy no longer compiles to: ${parts.join("; ")}`,
      fix: "run permdock generate --only rls (for declarative schemas, with rls.split including seeds and rls({ seeds: { out: 'supabase/migrations/' } }), which writes a new migration) and apply it",
    },
  ];
}
