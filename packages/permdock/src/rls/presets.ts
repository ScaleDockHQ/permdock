import type { Permission } from "../core/permission-types.ts";
import type {
  RlsCondition,
  RlsConditions,
  RlsSqlOptions,
} from "./conditions.ts";
import type { RlsPolicies, RlsPolicy, RlsPolicyInput } from "./policy.ts";
import type { RlsColumn, RlsRowOf, RlsTableName } from "./types.ts";

import { builtCondition, permittedTextSql, rlsIdent } from "./conditions.ts";
import { buildPolicy, splitTable } from "./policy.ts";

/** The four row commands a preset writes one policy each for. */
export type RlsRowCommand = "select" | "insert" | "update" | "delete";

const ROW_COMMANDS: readonly RlsRowCommand[] = [
  "select",
  "insert",
  "update",
  "delete",
];

/** One permission per command; a command left out gets no policy. */
export type RlsCommandPermissions = Partial<
  Readonly<Record<RlsRowCommand, Permission>>
>;

type PresetCommon = {
  /** Roles the policies apply to; `["authenticated"]` by default. */
  readonly to?: readonly string[];
  /** The start of each policy name, `<table>` by default. */
  readonly name?: string;
};

type Builder<DB> = RlsPolicies<DB>;

/**
 * The policy of one command whose rule is the same `test` on the existing and
 * the new row.
 */
function commandPolicy<Row>(
  command: RlsRowCommand,
  name: string,
  to: readonly string[] | undefined,
  test: (row: RlsConditions<Row>) => RlsCondition,
): RlsPolicyInput<Row> {
  const common = { name, ...(to === undefined ? {} : { to }) };
  switch (command) {
    case "select":
    case "delete":
      return { ...common, command, using: test };
    case "insert":
      return { ...common, command, check: test };
    case "update":
      return { ...common, command, using: test, check: test };
    default: {
      const unknown: never = command;
      throw new TypeError(`PermDock: unknown command ${String(unknown)}`);
    }
  }
}

type AnyRow = Record<string, unknown>;

/**
 * One policy over an untyped row: the preset's own signature has already
 * checked the table and columns against the database type.
 */
function built<DB>(
  rls: Builder<DB>,
  table: string,
  input: RlsPolicyInput<AnyRow>,
): RlsPolicy {
  return buildPolicy<AnyRow>(rls.options, table, input);
}

function prefix(table: string, name: string | undefined): string {
  return name ?? splitTable(table).table;
}

function commandsOf(
  commands: readonly RlsRowCommand[] | undefined,
): readonly RlsRowCommand[] {
  const list = commands ?? ROW_COMMANDS;
  if (list.length === 0) {
    throw new TypeError("PermDock: a preset needs at least one command");
  }
  return list;
}

function permissionsOf(
  permissions: RlsCommandPermissions,
  allowed: readonly RlsRowCommand[],
): readonly (readonly [RlsRowCommand, Permission])[] {
  const entries = allowed.flatMap(
    (command): (readonly [RlsRowCommand, Permission])[] => {
      const permission = permissions[command];
      return permission === undefined ? [] : [[command, permission]];
    },
  );
  if (entries.length === 0) {
    throw new TypeError(
      `PermDock: the preset needs a permission for at least one of ${allowed.join(", ")}`,
    );
  }
  return entries;
}

/**
 * Owner only: each command reaches the rows whose `column` holds the signed-in
 * user's id. Policies `<table>_<command>_owner`.
 */
export function ownerOnly<DB, T extends string>(
  rls: Builder<DB>,
  table: T & RlsTableName<DB>,
  options: PresetCommon & {
    readonly column: RlsColumn<RlsRowOf<DB, T>>;
    readonly commands?: readonly RlsRowCommand[];
  },
): readonly RlsPolicy[] {
  return commandsOf(options.commands).map((command) =>
    built(
      rls,
      table,
      commandPolicy(
        command,
        `${prefix(table, options.name)}_${command}_owner`,
        options.to,
        (row) => row.isUser(options.column),
      ),
    ),
  );
}

/**
 * Tenant member: any member of the row's scope instance reaches it, whatever
 * their role. Policies `<table>_<command>_member`.
 */
export function tenantMember<DB, T extends string>(
  rls: Builder<DB>,
  table: T & RlsTableName<DB>,
  options: PresetCommon & {
    readonly column: RlsColumn<RlsRowOf<DB, T>>;
    readonly scope?: string;
    readonly commands?: readonly RlsRowCommand[];
  },
): readonly RlsPolicy[] {
  return commandsOf(options.commands).map((command) =>
    built(
      rls,
      table,
      commandPolicy(
        command,
        `${prefix(table, options.name)}_${command}_member`,
        options.to,
        (row) =>
          row.member(
            options.column,
            options.scope === undefined ? {} : { scope: options.scope },
          ),
      ),
    ),
  );
}

/**
 * Tenant role: each command reaches the rows of the scope instances where the
 * caller's roles grant its permission. Policies `<table>_<command>`.
 */
export function tenantRole<DB, T extends string>(
  rls: Builder<DB>,
  table: T & RlsTableName<DB>,
  options: PresetCommon & {
    readonly column: RlsColumn<RlsRowOf<DB, T>>;
    readonly scope?: string;
    readonly permissions: RlsCommandPermissions;
  },
): readonly RlsPolicy[] {
  return permissionsOf(options.permissions, ROW_COMMANDS).map(
    ([command, permission]) =>
      built(
        rls,
        table,
        commandPolicy(
          command,
          `${prefix(table, options.name)}_${command}`,
          options.to,
          (row) =>
            row.permitted(
              options.column,
              permission,
              options.scope === undefined ? {} : { scope: options.scope },
            ),
        ),
      ),
  );
}

/**
 * Public read, tenant write: anyone, signed in or not, reads every row; each
 * write command needs its permission in the row's scope instance. Policies
 * `<table>_select_public` and `<table>_<command>`.
 */
export function publicReadTenantWrite<DB, T extends string>(
  rls: Builder<DB>,
  table: T & RlsTableName<DB>,
  options: Omit<PresetCommon, "to"> & {
    readonly column: RlsColumn<RlsRowOf<DB, T>>;
    readonly scope?: string;
    readonly permissions: Omit<RlsCommandPermissions, "select">;
    /** Roles that read; `["anon", "authenticated"]` by default. */
    readonly readers?: readonly string[];
  },
): readonly RlsPolicy[] {
  const name = prefix(table, options.name);
  return [
    built(rls, table, {
      name: `${name}_select_public`,
      command: "select",
      to: options.readers ?? ["anon", "authenticated"],
      using: (row) => row.always(),
    }),
    ...permissionsOf(options.permissions, ["insert", "update", "delete"]).map(
      ([command, permission]) =>
        built(
          rls,
          table,
          commandPolicy(command, `${name}_${command}`, undefined, (row) =>
            row.permitted(
              options.column,
              permission,
              options.scope === undefined ? {} : { scope: options.scope },
            ),
          ),
        ),
    ),
  ];
}

/**
 * Soft delete aware tenant access: a reader without the update permission sees
 * only rows whose `deletedAt` column is null, a holder of the update permission
 * also sees the deleted rows and may set or clear `deletedAt`, an insert cannot
 * create a deleted row, and no policy allows a hard delete. Postgres checks the
 * new row of an `update ... where` against the select policies too, so a select
 * policy that hid every deleted row would refuse the soft delete itself.
 * Policies `<table>_<command>`.
 */
export function softDeleteTenant<DB, T extends string>(
  rls: Builder<DB>,
  table: T & RlsTableName<DB>,
  options: PresetCommon & {
    readonly column: RlsColumn<RlsRowOf<DB, T>>;
    readonly scope?: string;
    /** The timestamp that marks a deleted row, `deleted_at` by default. */
    readonly deletedAt?: RlsColumn<RlsRowOf<DB, T>>;
    readonly permissions: Omit<RlsCommandPermissions, "delete">;
  },
): readonly RlsPolicy[] {
  const deletedAt: string = options.deletedAt ?? "deleted_at";
  const name = prefix(table, options.name);
  const scope = options.scope === undefined ? {} : { scope: options.scope };
  const to = options.to === undefined ? {} : { to: options.to };
  const writer = options.permissions.update;
  const tenant =
    (permission: Permission) =>
    (row: RlsConditions<AnyRow>): RlsCondition =>
      row.permitted(options.column, permission, scope);
  const live =
    (permission: Permission) =>
    (row: RlsConditions<AnyRow>): RlsCondition =>
      row.and(tenant(permission)(row), row.isNull(deletedAt));
  return permissionsOf(options.permissions, ["select", "insert", "update"]).map(
    ([command, permission]) => {
      switch (command) {
        case "select":
          return built(rls, table, {
            ...to,
            name: `${name}_select`,
            command,
            using:
              writer === undefined
                ? live(permission)
                : (row): RlsCondition =>
                    row.and(
                      tenant(permission)(row),
                      row.or(row.isNull(deletedAt), tenant(writer)(row)),
                    ),
          });
        case "insert":
          return built(rls, table, {
            ...to,
            name: `${name}_insert`,
            command,
            check: live(permission),
          });
        case "update":
          return built(rls, table, {
            ...to,
            name: `${name}_update`,
            command,
            using: tenant(permission),
            check: tenant(permission),
          });
        case "delete":
          throw new TypeError(
            "PermDock: softDeleteTenant writes no delete policy",
          );
        default: {
          const unknown: never = command;
          throw new TypeError(`PermDock: unknown command ${String(unknown)}`);
        }
      }
    },
  );
}

/**
 * Storage objects in tenant folders: an object in `bucket` belongs to the scope
 * instance named by the first segment of its path (`<tenant id>/<file>`), and
 * each command needs its permission there. Reads the segment with
 * `split_part(name, '/', 1)`, which Postgres evaluates inline, unlike
 * `storage.foldername`. Policies `<bucket>_objects_<command>` on
 * `storage.objects`.
 */
export function storageTenantFolder<DB>(
  rls: Builder<DB>,
  options: PresetCommon & {
    readonly bucket: string;
    readonly scope?: string;
    readonly permissions: RlsCommandPermissions;
  },
): readonly RlsPolicy[] {
  if (typeof options.bucket !== "string" || options.bucket === "") {
    throw new TypeError("PermDock: storageTenantFolder needs a bucket");
  }
  const name = options.name ?? `${options.bucket}_objects`;
  const folder = `split_part(${rlsIdent("name", "column")}, '/', 1)`;
  return permissionsOf(options.permissions, ROW_COMMANDS).map(
    ([command, permission]) => {
      const test = (row: RlsConditions<AnyRow>): RlsCondition =>
        row.and(
          row.eq("bucket_id", options.bucket),
          pathCondition(rls.options, folder, permission, options.scope),
        );
      return built(
        rls,
        "storage.objects",
        commandPolicy(command, `${name}_${command}`, options.to, test),
      );
    },
  );
}

/** The folder test, written by the builder from a path expression it owns. */
function pathCondition(
  options: RlsSqlOptions,
  folder: string,
  permission: Permission,
  scope: string | undefined,
): RlsCondition {
  return builtCondition(
    permittedTextSql(
      options,
      folder,
      permission,
      scope === undefined ? {} : { scope },
    ),
  );
}
