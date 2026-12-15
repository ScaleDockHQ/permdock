import type { Scope } from "../core/scopes.ts";
import type { Instant } from "../core/time.ts";
import type {
  Actor,
  CustomRole,
  Membership,
  Permission,
  Policy,
  Subject,
} from "../index.ts";

import { writableColumns } from "../cli/rls/field-write-values.ts";
import { membershipsClaim } from "../core/custom-roles.ts";
import { scopeList } from "../core/scopes.ts";
import {
  SQL_IDENT as IDENT,
  defaultSqlCommand,
  quoteSqlIdent as quoteIdent,
  quoteSqlTable as quoteTable,
} from "../core/sql.ts";
import {
  fromSnapshot,
  getPermDock,
  memoryCustomRoleSource,
  parseSnapshot,
} from "../index.ts";
import { supabaseTenantClaim } from "../supabase/budget.ts";

export type RlsDbOutcome = "allowed" | "filtered" | "rejected";

export type RlsParitySubject = {
  readonly id: string;
  readonly roles?: readonly string[];
  readonly tenant?: string;
  readonly memberships?: readonly Membership[];
  /**
   * Extra token claims, read in memory as `principal.claims.*`. They join the
   * JWT claims (`supabase`, `neon`); under `guc` each top-level claim is its
   * own `<prefix>.<name>` setting, strings as is and anything else as JSON.
   */
  readonly claims?: Readonly<Record<string, unknown>>;
  /** Acting party (for example a tenant-bound support session). */
  readonly actor?: Actor;
  /**
   * `'contact'`: a contact in memory, and the `principal_kind: 'contact'` claim
   * (`<prefix>.principal_kind` under `guc`) that `rls.contacts.table` reads in
   * `jwt` mode.
   */
  readonly kind?: "contact";
};

export type RlsParityFixture = {
  readonly name: string;
  readonly subject: RlsParitySubject;
  readonly permission: Permission;
  readonly row: Readonly<Record<string, unknown>>;
  readonly table: string;
  /**
   * With `fieldWrites`: the value to write to a column, in place of the one
   * derived from the row (null, object and array columns have none).
   */
  readonly writeValues?: Readonly<Record<string, unknown>>;
};

export type RlsQueryResult = {
  readonly rows: readonly Record<string, unknown>[];
  readonly rowCount?: number;
  readonly code?: string;
};

export type RlsQueryFn = (
  sql: string,
  values?: readonly unknown[],
) => Promise<RlsQueryResult>;

export type RlsParityOptions = {
  readonly query: RlsQueryFn;
  readonly fixtures: readonly RlsParityFixture[];
  /**
   * `supabase` and `neon` set `request.jwt.claims`; a test database stubs
   * `auth.jwt()` / `auth.uid()` or `auth.session()` / `auth.user_id()` over
   * it.
   */
  readonly dialect?: "supabase" | "neon" | "guc";
  readonly gucPrefix?: string;
  readonly tenantClaim?: string;
  /**
   * Claim (or `guc` setting) the RLS helpers read global roles from. Default
   * `user_role`.
   */
  readonly roleClaim?: string;
  readonly role?: "authenticated" | "anon";
  /**
   * Tenant-defined roles the subjects' memberships may hold. `decide` resolves
   * them through a `CustomRoleSource`; each membership's claim carries them as
   * the compact `grants` map, which the helpers read in `jwt` mode. Seeding the
   * `database`-mode tables is the caller's job.
   */
  readonly customRoles?: readonly CustomRole[];
  /**
   * The instant `can()` and the snapshot client read for a clock condition
   * (`clock.after('PT24H')`). The database reads its own `now()`, which a
   * session cannot set, so give a fixture row dates hours from `now`, never
   * seconds, and pass an instant close to the database's.
   */
  readonly now?: Instant;
  /**
   * Also decide each case from the subject's serialized snapshot
   * (`fromSnapshot`); it must agree.
   */
  readonly snapshot?: boolean;
  /**
   * With `rls.fields: 'views'`: for each instance read, the row of
   * `<table>_visible` must hold exactly the columns `pick` keeps (plus the key,
   * which always passes through). A table with no view is read directly.
   */
  readonly fieldViews?: boolean;
  /**
   * With `rls.fieldWrites`: for each `update` fixture, try one update per
   * column of the row (the key and the scope keys aside) and compare whether it
   * went through with `can(permission, row, { field })`.
   */
  readonly fieldWrites?: boolean;
};

/**
 * One column's write: what `can(..., { field })` says and what the database
 * did.
 */
export type RlsWriteOutcome = {
  readonly column: string;
  readonly app: boolean;
  /**
   * `true` when the update changed the row, `false` when refused, else the
   * error code.
   */
  readonly database: boolean | string;
};

/** Columns with a value in the view's row and in `pick`'s result, sorted. */
export type RlsFieldsOutcome = {
  readonly app: readonly string[];
  readonly database: readonly string[] | string;
};

export type RlsParityCase = {
  readonly name: string;
  readonly granted: boolean;
  readonly database: RlsDbOutcome;
  /** The snapshot's decision, with `snapshot: true`. */
  readonly snapshot?: boolean;
  /**
   * The field view check, with `fieldViews: true`; `database` is an error code
   * when the read failed.
   */
  readonly fields?: RlsFieldsOutcome;
  /** The per-column update check, with `fieldWrites: true`. */
  readonly writes?: readonly RlsWriteOutcome[];
  readonly ok: boolean;
};

export type RlsParityReport = {
  readonly ok: boolean;
  readonly results: readonly RlsParityCase[];
};

function toSubject(input: RlsParitySubject): Subject {
  return {
    principal: {
      id: input.id,
      roles: input.roles ?? [],
      ...(input.tenant === undefined ? {} : { tenant: input.tenant }),
      ...(input.kind === undefined ? {} : { kind: input.kind }),
      memberships: input.memberships ?? [],
      ...(input.claims === undefined ? {} : { claims: input.claims }),
    },
    ...(input.actor === undefined ? {} : { actor: input.actor }),
    context: {},
  };
}

function actorClaim(actor: Actor): Readonly<Record<string, unknown>> {
  return {
    // An OAuth client chain carries no `kind`; naming one is an invalid actor.
    ...(actor.kind === "oauth-client" ? {} : { kind: actor.kind }),
    sub: actor.id,
    ...(actor["sessionId"] === undefined
      ? {}
      : { session_id: actor["sessionId"] }),
    ...(actor.sessionKind === undefined
      ? {}
      : { session_kind: actor.sessionKind }),
    ...(actor.tenant === undefined ? {} : { tenant_id: actor.tenant }),
    ...(actor.grantRef === undefined ? {} : { grant_ref: actor.grantRef }),
    ...(actor.readOnly === undefined ? {} : { read_only: actor.readOnly }),
  };
}

function rowId(row: Readonly<Record<string, unknown>>): unknown {
  return row["id"];
}

type Setting = { readonly sql: string; readonly values: readonly unknown[] };

function setting(name: string, value: string): Setting {
  return { sql: "select set_config($1, $2, true)", values: [name, value] };
}

/**
 * The session state the generated helpers read: JWT claims for `supabase`, GUCs
 * for `guc` (roles as a comma list, memberships as JSON).
 */
function subjectSettings(
  dialect: "supabase" | "neon" | "guc",
  subject: RlsParitySubject,
  gucPrefix: string,
  tenantClaim: string,
  roleClaim: string,
  customRoles: readonly CustomRole[],
  scopes: readonly Scope[],
): readonly Setting[] {
  const roles = subject.roles ?? [];
  const memberships = membershipsClaim(
    subject.memberships ?? [],
    customRoles,
    scopes,
  );
  if (dialect === "supabase" || dialect === "neon") {
    const claims = {
      ...subject.claims,
      sub: subject.id,
      role: "authenticated",
      [roleClaim]: roles.length === 1 ? roles[0] : roles,
      [tenantClaim]: subject.tenant,
      memberships,
      ...(subject.actor === undefined
        ? {}
        : { act: actorClaim(subject.actor) }),
      ...(subject.kind === "contact" ? { principal_kind: "contact" } : {}),
    };
    return [setting("request.jwt.claims", JSON.stringify(claims))];
  }
  const settings = [
    ...Object.entries(subject.claims ?? {}).map(([name, value]) => {
      if (!IDENT.test(name)) {
        throw new Error(`PermDock: unsafe claim name '${name}'`);
      }
      return setting(
        `${gucPrefix}.${name}`,
        typeof value === "string" ? value : JSON.stringify(value),
      );
    }),
    setting(`${gucPrefix}.user_id`, subject.id),
    setting(`${gucPrefix}.${roleClaim}`, roles.join(",")),
    setting(`${gucPrefix}.memberships`, JSON.stringify(memberships)),
    ...(subject.kind === "contact"
      ? [setting(`${gucPrefix}.principal_kind`, "contact")]
      : []),
  ];
  return subject.tenant === undefined
    ? settings
    : [...settings, setting(`${gucPrefix}.${tenantClaim}`, subject.tenant)];
}

/**
 * The statement a case runs. With field views it reads back only the key, so a
 * base table whose restricted columns are revoked does not reject it.
 */
function statementSql(action: string, table: string, keyOnly: boolean): string {
  // A lookup grant reaches rows through `<table>_lookup`, never the table.
  const quoted = quoteTable(action === "lookup" ? `${table}_lookup` : table);
  const id = quoteIdent("id");
  const back = keyOnly ? id : "*";
  const command = defaultSqlCommand(action) ?? "select";
  switch (command) {
    case "select":
      return `select ${back} from ${quoted} where ${id} = $1`;
    case "update":
      return `update ${quoted} set ${id} = ${id} where ${id} = $1 returning ${back}`;
    case "insert":
      return `insert into ${quoted} (${id}) values ($1) returning ${back}`;
    case "delete":
      return `delete from ${quoted} where ${id} = $1 returning ${back}`;
    default: {
      const unhandled: never = command;
      return unhandled;
    }
  }
}

function valued(row: unknown): readonly string[] {
  if (row === null || typeof row !== "object") {
    return [];
  }
  // SAFETY: row was checked to be a non-null object above; values stay unknown.
  const record = row as Readonly<Record<string, unknown>>;
  return Object.keys(record)
    .filter((name) => record[name] !== null && record[name] !== undefined)
    .toSorted();
}

function isRead(action: string): boolean {
  return action === "read" || action === "get" || action === "list";
}

async function viewColumns(
  query: RlsQueryFn,
  table: string,
  key: unknown,
): Promise<readonly string[] | string> {
  const id = quoteIdent("id");
  await query("savepoint permdock_fields");
  const view = await query(
    `select * from ${quoteTable(`${table}_visible`)} where ${id} = $1`,
    [key],
  );
  if (view.code === undefined) {
    return valued(view.rows[0]);
  }
  await query("rollback to savepoint permdock_fields");
  if (view.code !== "42P01") {
    return view.code;
  }
  const base = await query(
    `select * from ${quoteTable(table)} where ${id} = $1`,
    [key],
  );
  return base.code ?? valued(base.rows[0]);
}

/**
 * Updates each column in a savepoint of its own, so a refusal or a change does
 * not reach the next column.
 */
async function writeColumns(
  query: RlsQueryFn,
  table: string,
  key: unknown,
  columns: readonly { readonly column: string; readonly value: unknown }[],
  appCan: (column: string) => boolean,
): Promise<readonly RlsWriteOutcome[]> {
  const id = quoteIdent("id");
  const out: RlsWriteOutcome[] = [];
  for (const { column, value } of columns) {
    await query("savepoint permdock_write");
    const result = await query(
      `update ${quoteTable(table)} set ${quoteIdent(column)} = $2 where ${id} = $1 returning ${id}`,
      [key, value],
    );
    await query("rollback to savepoint permdock_write");
    const refused = result.code === undefined || result.code === "42501";
    out.push({
      column,
      app: appCan(column),
      database: refused
        ? result.code === undefined &&
          (result.rowCount ?? result.rows.length) > 0
        : result.code,
    });
  }
  return out;
}

function dbOutcome(result: RlsQueryResult): RlsDbOutcome {
  if (result.code === "42501") {
    return "rejected";
  }
  const count = result.rowCount ?? result.rows.length;
  return count > 0 ? "allowed" : "filtered";
}

export async function testRlsParity<TUser>(
  policy: Policy<TUser>,
  options: RlsParityOptions,
): Promise<RlsParityReport> {
  const dialect = options.dialect ?? "guc";
  const gucPrefix = options.gucPrefix ?? "app";
  const tenantClaim = options.tenantClaim ?? supabaseTenantClaim;
  const roleClaim = options.roleClaim ?? "user_role";
  const role = options.role ?? "authenticated";
  const customRoles = options.customRoles ?? [];
  const scopes = scopeList(policy.scopes);
  const decideOptions =
    options.now === undefined ? undefined : { now: options.now };

  async function runCase(fixture: RlsParityFixture): Promise<RlsParityCase> {
    // SAFETY: TUser is erased at the policy boundary; toSubject builds the Subject createPermDock reads.
    const permdock = await getPermDock(
      policy,
      toSubject(fixture.subject) as TUser,
      { customRoles: memoryCustomRoleSource(customRoles) },
    );
    // SAFETY: each branch casts to the kind just checked; Permission's kind parameter does not narrow.
    const granted =
      fixture.permission.kind === "collection"
        ? permdock.can(
            fixture.permission as Permission<string, unknown, "collection">,
            fixture.row,
            decideOptions,
          )
        : permdock.can(
            fixture.permission as Permission<string, unknown, "instance">,
            fixture.row,
            decideOptions,
          );
    let fromClient: boolean | undefined;
    if (options.snapshot === true) {
      const snapshot = permdock.snapshot();
      if (typeof snapshot !== "object" || snapshot instanceof Promise) {
        throw new TypeError(
          "PermDock: testRlsParity needs an unsigned snapshot",
        );
      }
      // SAFETY: the snapshot client's can() treats both kinds alike at runtime; the row is optional.
      fromClient = fromSnapshot(parseSnapshot(JSON.stringify(snapshot))).can(
        fixture.permission as Permission<string, unknown, "instance">,
        fixture.row,
        decideOptions,
      );
    }
    await options.query("begin");
    try {
      await options.query(
        `set local role ${quoteIdent(role === "anon" && dialect === "neon" ? "anonymous" : role)}`,
      );
      for (const item of subjectSettings(
        dialect,
        fixture.subject,
        gucPrefix,
        tenantClaim,
        roleClaim,
        customRoles,
        scopes,
      )) {
        await options.query(item.sql, item.values);
      }
      if (options.fieldWrites === true) {
        await options.query("savepoint permdock_case");
      }
      const result = await options.query(
        statementSql(
          fixture.permission.action,
          fixture.table,
          options.fieldViews === true || options.fieldWrites === true,
        ),
        [rowId(fixture.row)],
      );
      if (options.fieldWrites === true && result.code !== undefined) {
        await options.query("rollback to savepoint permdock_case");
      }
      const database = dbOutcome(result);
      const agrees = granted
        ? database === "allowed"
        : database === "filtered" || database === "rejected";
      let fields: RlsFieldsOutcome | undefined;
      if (
        options.fieldViews === true &&
        fixture.permission.kind === "instance" &&
        isRead(fixture.permission.action)
      ) {
        const key =
          policy.resources.get(fixture.permission.resource)?.id ?? "id";
        // SAFETY: the if above checked fixture.permission.kind === 'instance'.
        const kept = new Set(
          granted
            ? valued(
                permdock.pick(
                  fixture.permission as Permission<string, unknown, "instance">,
                  fixture.row,
                ),
              )
            : [],
        );
        if (
          granted &&
          fixture.row[key] !== null &&
          fixture.row[key] !== undefined
        ) {
          kept.add(key);
        }
        fields = {
          app: [...kept].toSorted(),
          database: await viewColumns(
            options.query,
            fixture.table,
            rowId(fixture.row),
          ),
        };
      }
      let writes: readonly RlsWriteOutcome[] | undefined;
      if (
        options.fieldWrites === true &&
        fixture.permission.kind === "instance" &&
        defaultSqlCommand(fixture.permission.action) === "update"
      ) {
        const { resource } = fixture.permission;
        const skip = new Set([
          policy.resources.get(resource)?.id ?? "id",
          ...scopes.flatMap((scope) =>
            scope.key === undefined ? [] : [scope.key],
          ),
        ]);
        const { permission } = fixture;
        writes = await writeColumns(
          options.query,
          fixture.table,
          rowId(fixture.row),
          writableColumns(fixture.row, skip, fixture.writeValues),
          // SAFETY: the if above checked fixture.permission.kind === 'instance'.
          (field) =>
            permdock.can(
              permission as Permission<string, unknown, "instance">,
              fixture.row,
              { field },
            ),
        );
      }
      const writesOk =
        writes === undefined ||
        writes.every((item) => item.database === item.app);
      const fieldsOk =
        fields === undefined ||
        (typeof fields.database !== "string" &&
          fields.database.join("\u0000") === fields.app.join("\u0000"));
      const ok =
        agrees &&
        fieldsOk &&
        writesOk &&
        (fromClient === undefined || fromClient === granted);
      return {
        name: fixture.name,
        granted,
        database,
        ...(fromClient === undefined ? {} : { snapshot: fromClient }),
        ...(fields === undefined ? {} : { fields }),
        ...(writes === undefined ? {} : { writes }),
        ok,
      };
    } finally {
      await options.query("rollback");
    }
  }

  async function runAll(
    remaining: readonly RlsParityFixture[],
    acc: readonly RlsParityCase[],
  ): Promise<readonly RlsParityCase[]> {
    const [head, ...tail] = remaining;
    if (head === undefined) {
      return acc;
    }
    return runAll(tail, [...acc, await runCase(head)]);
  }

  const results = await runAll(options.fixtures, []);
  return { ok: results.every((item) => item.ok), results };
}
