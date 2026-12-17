import type { Condition } from "../../conditions/ast.ts";
import type { SqlCommand } from "../../core/sql.ts";
import type { RlsSqlContext } from "./context.ts";
import type { RlsGrant } from "./grants.ts";

import { configError } from "../core/errors.ts";
import { approvalGrantKey } from "./grants.ts";
import { quoteIdent, quoteLiteral, quoteQualified } from "./quote.ts";
import { subjectIdSql } from "./subject.ts";

/**
 * SQL predicate for `rls.approvals.grants: true`: an approved, unconsumed
 * request exists in the approval store for the caller, permission, and row.
 */
export function approvalRequestExistsSql(
  ctx: RlsSqlContext,
  permissionKey: string,
  idColumn: string,
): string | undefined {
  if (ctx.approvalGrants === undefined) {
    return undefined;
  }
  const table = quoteQualified(ctx.approvalGrants.table);
  const idRef = quoteIdent(idColumn);
  return `exists (select 1 from ${table} a where a.status = 'approved' and a.consumed_at is null and a.principal_id = ${subjectIdSql(ctx)} and a.body ->> 'permission' = ${quoteLiteral(permissionKey)} and (a.body ->> 'resourceId' is null or a.body ->> 'resourceId' = (${idRef})::text))`;
}

export type PreparedGrant = {
  readonly item: RlsGrant;
  readonly command: SqlCommand | "none";
  readonly table: string;
  readonly purpose?: readonly string[];
  /** Row condition on the existing row (`USING`). */
  readonly using?: Condition;
  /** Row condition on the proposed row (`WITH CHECK`). */
  readonly check?: Condition;
  /** Compiled from a grant carrying an `approval` requirement. */
  readonly approval?: true;
};

function signature(entry: PreparedGrant, byFields: boolean): string {
  const base = [
    entry.item.grant.effect,
    entry.using ?? null,
    entry.check ?? null,
    ...(entry.purpose === undefined ? [] : [entry.purpose.toSorted()]),
  ];
  return JSON.stringify(
    byFields ? [...base, entry.item.grant.fields ?? null] : base,
  );
}

function groupOf(
  permission: string,
  list: readonly PreparedGrant[],
): string | undefined {
  const names = [
    ...new Set(
      list.flatMap((entry) =>
        entry.item.grant.group === undefined ? [] : [entry.item.grant.group],
      ),
    ),
  ].toSorted();
  if (names.length > 1) {
    throw configError(
      `PermDock CLI: grants of ${permission} with one condition name the groups ${names.join(", ")}; give them one group`,
    );
  }
  return names[0];
}

/**
 * Grant keys per permission: the key is the permission, split into
 * `permission#n` when role grants carry different portable conditions (or
 * effects), one key per condition group; a group whose grants set `group` is
 * `permission#<group>` instead. Approval grants get their own `#approval` key
 * so they never collide with or renumber regular grant keys.
 */
export function assignGrantKeys(
  entries: readonly PreparedGrant[],
  byFields: (entry: PreparedGrant) => boolean,
): Map<PreparedGrant, string> {
  const groups = new Map<string, Map<string, PreparedGrant[]>>();
  const approvalGroups = new Map<string, Map<string, PreparedGrant[]>>();
  for (const entry of entries) {
    if (entry.item.access.kind !== "role") {
      continue;
    }
    const key = entry.item.grant.permission.key;
    const target = entry.approval === true ? approvalGroups : groups;
    const byCondition = target.get(key) ?? new Map<string, PreparedGrant[]>();
    const sig = signature(entry, byFields(entry));
    byCondition.set(sig, [...(byCondition.get(sig) ?? []), entry]);
    target.set(key, byCondition);
  }
  const keys = new Map<PreparedGrant, string>();
  for (const [permission, byCondition] of groups) {
    const lists = [...byCondition.values()];
    const named = new Set<string>();
    for (const [index, list] of lists.entries()) {
      const group = groupOf(permission, list);
      if (group !== undefined && named.has(group)) {
        throw configError(
          `PermDock CLI: grants of ${permission} with different conditions share group '${group}'; a group names one condition`,
        );
      }
      if (group !== undefined) {
        named.add(group);
      }
      const grantKey =
        group === undefined
          ? lists.length === 1
            ? permission
            : `${permission}#${index + 1}`
          : `${permission}#${group}`;
      for (const entry of list) {
        keys.set(entry, grantKey);
      }
    }
  }
  for (const [permission, byCondition] of approvalGroups) {
    const lists = [...byCondition.values()];
    for (const [index, list] of lists.entries()) {
      const grantKey = approvalGrantKey(permission, index);
      for (const entry of list) {
        keys.set(entry, grantKey);
      }
    }
  }
  return keys;
}
