import type { Scope } from "../../core/scopes.ts";
import type { CustomRole, Policy } from "../../index.ts";
import type { CommandResult } from "../core/result.ts";
import type { RlsFixture } from "../fixtures.ts";
import type { SqlConnect } from "../pg.ts";
import type { PermDockConfig } from "../types.ts";
import type { RlsFinding } from "./verify-findings.ts";
import type { VerifyIgnore } from "./verify-findings.ts";
import type { InProcess, Subject } from "./verify-pgtap.ts";

import { isRecord } from "../../core/compact.ts";
import { policyRowConditionKeys } from "../../core/row-conditions.ts";
import { scopeList } from "../../core/scopes.ts";
import { findPermission } from "../../index.ts";
import { describeError } from "../core/errors.ts";
import { fixturePurpose } from "../fixtures.ts";
import { commandFor } from "../sql/compile.ts";
import {
  HELPER_TABLE_POLICIES_SQL,
  helperTablePoliciesFromRows,
  rowConditionMessage,
} from "../sql/helper-calls.ts";
import { inheritedRowsHelper, loggedReadFunction } from "../sql/names.ts";
import { quoteIdent, quoteTable } from "../sql/quote.ts";
import { tableNameOf } from "../sql/tables.ts";
import { FIELD_VIEWS, viewName } from "./fields.ts";
import { rlsFinding, verifyResult } from "./verify-findings.ts";
import {
  customRoleRows,
  customRoleSchema,
  rowId,
  seedsCustomRoleTables,
  statementFor,
  subjectOf,
  subjectSettings,
} from "./verify-pgtap.ts";
import { verifyTree } from "./verify-tree.ts";

/** A fixture's part of a finding id: its subject and row. */
export function fixtureKey(fixture: RlsFixture): string {
  return `${fixture.subject.id}/${String(rowId(fixture.row))}`;
}

/** Columns of `row` that hold a value; a masked column reads as null. */
function valuedColumns(row: unknown): readonly string[] {
  return isRecord(row)
    ? Object.keys(row)
        .filter((name) => row[name] !== null && row[name] !== undefined)
        .toSorted()
    : [];
}

/**
 * What a field view returns for a row: nothing for a denied row, otherwise
 * `pick`'s columns with a value plus the key, which always passes through.
 */
export function expectedFields(
  granted: boolean,
  picked: unknown,
  key: string,
  row: unknown,
): readonly string[] {
  if (!granted) {
    return [];
  }
  const kept = new Set(valuedColumns(picked));
  if (isRecord(row) && row[key] !== null && row[key] !== undefined) {
    kept.add(key);
  }
  return [...kept].toSorted();
}

function fieldsMismatch(
  fixture: RlsFixture,
  want: readonly string[],
  seen: readonly string[] | string,
): readonly RlsFinding[] {
  const kept = want.join(", ");
  const mismatch = (message: string): RlsFinding =>
    rlsFinding("field-mismatch", fixture.action, fixtureKey(fixture), message);
  if (typeof seen === "string") {
    return [
      mismatch(
        `${fixture.action}: field view read failed (${seen}), pick keeps [${kept}]`,
      ),
    ];
  }
  return seen.join(", ") === kept
    ? []
    : [
        mismatch(
          `${fixture.action} ${String(rowId(fixture.row))}: field view returns [${seen.join(", ")}], pick keeps [${kept}]`,
        ),
      ];
}

/**
 * The field view's columns for the fixture's row: the view, or the table itself
 * when no grant limits its fields.
 */
async function viewFields(
  query: QueryFn,
  table: string,
  key: unknown,
): Promise<readonly string[] | string> {
  const view = quoteTable(viewName(table, FIELD_VIEWS.view));
  const id = quoteIdent("id");
  await query("savepoint permdock_fields");
  const result = await query(`select * from ${view} where ${id} = $1`, [key]);
  if (result.code === undefined) {
    return valuedColumns(result.rows[0]);
  }
  await query("rollback to savepoint permdock_fields");
  if (result.code !== "42P01") {
    return result.code;
  }
  const base = await query(
    `select * from ${quoteTable(table)} where ${id} = $1`,
    [key],
  );
  return base.code ?? valuedColumns(base.rows[0]);
}

/**
 * One update per column in a savepoint of its own; `can(..., { field })` must
 * say whether it goes through.
 */
async function writeMismatches(
  query: QueryFn,
  fixture: RlsFixture,
  table: string,
  writes: NonNullable<InProcess["writes"]>,
): Promise<readonly RlsFinding[]> {
  const id = quoteIdent("id");
  const found: RlsFinding[] = [];
  for (const { column, writable, value } of writes) {
    await query("savepoint permdock_write");
    const result = await query(
      `update ${quoteTable(table)} set ${quoteIdent(column)} = $2 where ${id} = $1 returning ${id}`,
      [rowId(fixture.row), value],
    );
    await query("rollback to savepoint permdock_write");
    const refused = result.code === undefined || result.code === "42501";
    const went = result.code === undefined && (result.rowCount ?? 0) > 0;
    if (!refused) {
      found.push(
        rlsFinding(
          "field-mismatch",
          fixture.action,
          fixtureKey(fixture),
          `${fixture.action} ${String(rowId(fixture.row))}: writing ${column} failed (${result.code ?? "unknown"}); name a value for it in newRow`,
        ),
      );
    } else if (went !== writable) {
      found.push(
        rlsFinding(
          "field-mismatch",
          fixture.action,
          fixtureKey(fixture),
          `${fixture.action} ${String(rowId(fixture.row))}: can(..., { field: '${column}' }) is ${String(writable)}, the update ${went ? "went through" : "was refused"}`,
        ),
      );
    }
  }
  return found;
}

type QueryFn = (
  sql: string,
  values?: readonly unknown[],
) => Promise<{
  readonly rows: readonly Record<string, unknown>[];
  readonly rowCount?: number;
  readonly code?: string;
}>;

/**
 * Writes the custom roles into the `database`-mode tables; the fixture
 * transaction rolls them back.
 */
async function seedCustomRoles(
  query: QueryFn,
  schema: string,
  customRoles: readonly CustomRole[],
  scopes: readonly Scope[],
): Promise<void> {
  for (const row of customRoleRows(schema, customRoles, scopes)) {
    const result = await query(row.sql, row.values);
    if (result.code !== undefined) {
      throw new Error(
        `PermDock CLI: rls verify --db-url-stdin could not seed custom roles (${result.code}); connect as a role that owns the custom_role_* tables`,
      );
    }
  }
}

async function bindSubject(
  query: QueryFn,
  fixture: RlsFixture,
  subject: Subject,
): Promise<void> {
  if (fixture.subject.anonymous === true) {
    await query('set local role "anon"');
    return;
  }
  await query('set local role "authenticated"');
  for (const [name, value] of subjectSettings(fixture, subject)) {
    await query("select set_config($1, $2, true)", [name, value]);
  }
}

/**
 * A read of a resource that logs reads: `permdock_read_<resource>` for the
 * fixture's row under its purpose must return the row exactly when
 * `permitted_<resource>_rows` holds it under that purpose, and when `can()`
 * granted it in process. Runs inside the fixture's rolled-back transaction, so
 * the audit rows it writes are discarded.
 */
async function loggedReadParity(
  query: QueryFn,
  read: {
    readonly schema: string;
    readonly resource: string;
    /** The resource's id column. */
    readonly id: string;
    readonly fixture: RlsFixture;
    readonly purpose: string;
    readonly granted: boolean;
  },
): Promise<readonly RlsFinding[]> {
  const { fixture, purpose } = read;
  const schema = quoteIdent(read.schema);
  const id = String(rowId(fixture.row));
  const finding = (message: string): RlsFinding =>
    rlsFinding(
      "read-parity",
      fixture.action,
      `${fixtureKey(fixture)}/${purpose}`,
      `${fixture.action} for ${purpose}: ${message}`,
    );
  await query("savepoint permdock_read");
  const returned = await query(
    `select exists (select 1 from ${schema}.${quoteIdent(loggedReadFunction(read.resource))}($1, null, $2) r where r.${quoteIdent(read.id)}::text = $3) as held`,
    [fixture.action, purpose, id],
  );
  await query("rollback to savepoint permdock_read");
  const viaFunction =
    returned.code === undefined && returned.rows[0]?.["held"] === true;
  const ids = await query(
    `select set_config('permdock.purpose', $2, true), exists (select 1 from ${schema}.${quoteIdent(inheritedRowsHelper(read.resource))}($1) r where r::text = $3) as held`,
    [fixture.action, purpose, id],
  );
  const viaHelper = ids.rows[0]?.["held"] === true;
  const out: RlsFinding[] = [];
  if (viaFunction !== viaHelper) {
    out.push(
      finding(
        `${loggedReadFunction(read.resource)} ${viaFunction ? "returned" : "did not return"} the row, ${inheritedRowsHelper(read.resource)} ${viaHelper ? "holds" : "does not hold"} it`,
      ),
    );
  }
  if (viaFunction !== read.granted) {
    out.push(
      finding(
        `in-process ${read.granted ? "granted" : "denied"}, ${loggedReadFunction(read.resource)} ${viaFunction ? "returned the row" : returned.code === "42501" ? "refused the read" : "did not return the row"}`,
      ),
    );
  }
  return out;
}

export async function verifyAgainstDatabase(input: {
  readonly db: string;
  readonly policy: Policy;
  readonly fixtures: readonly RlsFixture[];
  readonly customRoles: readonly CustomRole[];
  readonly config: PermDockConfig;
  readonly inProcess: readonly InProcess[];
  readonly connect: SqlConnect;
}): Promise<{
  readonly mismatches: readonly RlsFinding[];
  readonly notes: readonly string[];
}> {
  const client = await input.connect(input.db);
  const seedsTables = seedsCustomRoleTables(input.config);
  const schema = customRoleSchema(input.config);
  const scopes = scopeList(input.policy.scopes);
  const subject = subjectOf(input.config, input.customRoles, scopes);
  const query: QueryFn = async (sql, values) => {
    try {
      const result = await client.query(
        sql,
        values === undefined ? [] : [...values],
      );
      return {
        rows: result.rows,
        rowCount: result.rowCount ?? result.rows.length,
      };
    } catch (cause) {
      const code =
        cause !== null &&
        typeof cause === "object" &&
        "code" in cause &&
        typeof cause.code === "string"
          ? cause.code
          : undefined;
      return { rows: [], rowCount: 0, ...(code === undefined ? {} : { code }) };
    }
  };
  const mismatches: RlsFinding[] = [];
  const notes: string[] = [];
  try {
    const conditioned = policyRowConditionKeys(input.policy);
    for (const found of helperTablePoliciesFromRows(
      (await query(HELPER_TABLE_POLICIES_SQL)).rows,
    )) {
      const keys = found.keys.filter((key) => conditioned.has(key));
      if (keys.length > 0) {
        mismatches.push(
          rlsFinding(
            "condition-blind",
            found.table,
            found.name,
            `PD037 ${rowConditionMessage(found, keys)}`,
          ),
        );
      }
    }
    for (const [index, fixture] of input.fixtures.entries()) {
      const permission = findPermission(
        input.policy.permissions,
        fixture.action,
      );
      const status = input.inProcess[index];
      if (permission === undefined || status === undefined) {
        continue;
      }
      if (status.kind === "opaque") {
        notes.push(`${fixture.action}: opaque grant untestable app-side`);
        continue;
      }
      if (input.config.rls?.tables?.[permission.resource] === false) {
        notes.push(
          `${fixture.action}: rls.tables.${permission.resource} is false, so there is no table`,
        );
        continue;
      }
      const table = tableNameOf(
        input.config.rls?.tables?.[permission.resource],
        permission.resource,
        input.config.rls?.tables,
      );
      await query("begin");
      try {
        if (seedsTables) {
          await seedCustomRoles(query, schema, input.customRoles, scopes);
        }
        await bindSubject(query, fixture, subject);
        const audit = input.policy.resources.get(permission.resource)?.audit;
        if (
          audit !== undefined &&
          commandFor(permission.action, input.config.rls?.actions) === "select"
        ) {
          mismatches.push(
            ...(await loggedReadParity(query, {
              schema: customRoleSchema(input.config),
              resource: permission.resource,
              id: input.policy.resources.get(permission.resource)?.id ?? "id",
              fixture,
              purpose: fixturePurpose(fixture, audit) ?? "",
              granted: status.granted,
            })),
          );
          continue;
        }
        const statement = statementFor(fixture, permission.action, table);
        // A refused statement aborts the transaction; the per-column updates below need it alive.
        await query("savepoint permdock_case");
        const result = await query(statement.sql, statement.values);
        if (result.code !== undefined) {
          await query("rollback to savepoint permdock_case");
        }
        const count = result.rowCount ?? result.rows.length;
        const database =
          result.code === "42501"
            ? "rejected"
            : count > 0
              ? "allowed"
              : "filtered";
        const ok = status.granted
          ? database === "allowed"
          : database === "filtered" || database === "rejected";
        if (!ok) {
          mismatches.push(
            rlsFinding(
              "parity-mismatch",
              fixture.action,
              fixtureKey(fixture),
              `${fixture.action}: in-process ${status.granted ? "granted" : "denied"}, database ${database}`,
            ),
          );
        } else if (status.kind === "sqlFunction") {
          notes.push(`${fixture.action}: verified through twin`);
        }
        if (status.writes !== undefined) {
          mismatches.push(
            ...(await writeMismatches(query, fixture, table, status.writes)),
          );
        }
        mismatches.push(
          ...(status.fields === undefined
            ? []
            : fieldsMismatch(
                fixture,
                status.fields,
                await viewFields(query, table, rowId(fixture.row)),
              )),
        );
      } finally {
        await query("rollback");
      }
    }
  } finally {
    await client.end();
  }
  return { mismatches, notes };
}

/**
 * `--tree`: seeds a generated object graph in a rolled-back transaction and
 * compares `can()` with RLS.
 */
export async function verifyTreeAgainstDatabase(
  db: string,
  policy: Policy,
  config: PermDockConfig,
  connect: SqlConnect,
  ignore: readonly VerifyIgnore[],
): Promise<CommandResult> {
  const client = await connect(db);
  const scopes = scopeList(policy.scopes);
  const query = async (
    sql: string,
    values?: readonly unknown[],
  ): Promise<{ readonly rows: readonly Record<string, unknown>[] }> => {
    const result = await client.query(
      sql,
      values === undefined ? [] : [...values],
    );
    return { rows: result.rows };
  };
  const loose: QueryFn = async (sql, values) => {
    await query(sql, values);
    return { rows: [] };
  };
  try {
    await query("begin");
    const result = await verifyTree({
      policy,
      config,
      query,
      bind: (subject) =>
        bindSubject(
          loose,
          { subject: { id: subject }, row: {}, action: "read" },
          subjectOf(config, [], scopes),
        ),
    });
    return verifyResult({
      findings: result.mismatches,
      ignore,
      notes: result.notes,
      summary: `verified ${String(result.checked)} tree check(s) against the database (${String(result.granted)} granted)`,
    });
  } catch (cause) {
    const message = describeError(cause);
    return {
      code: 2,
      output: `PermDock CLI: rls verify --tree could not seed the tree (${message}); connect as a role that owns the tables and is a member of authenticated`,
    };
  } finally {
    await client.query("rollback", []).catch(() => undefined);
    await client.end();
  }
}
