import type { Policy } from "../../index.ts";
import type { CompiledBranch } from "../sql/compile.ts";
import type { RlsSqlContext } from "../sql/context.ts";
import type { FieldColumn } from "./fields.ts";

import { configError } from "../core/errors.ts";
import { quoteIdent, quoteLiteral, quoteQualified } from "../sql/quote.ts";
import { FIELD_VIEWS, maskSql, schemaColumns, viewName } from "./fields.ts";
import { orSql } from "./policies.ts";

/** Names of the lookup objects. Part of the SQL contract. */
export const LOOKUP_VIEWS = {
  /** `<table>_lookup`: the view a picker reads, a key and a label. */
  view: "_lookup",
} as const;

/**
 * One view per table whose `lookup` grants name fields: the columns a picker
 * shows, for the rows a lookup grant reaches.
 */
export type LookupView = {
  readonly resource: string;
  readonly table: string;
  readonly view: string;
  /** The row key; shown on every row the view returns. */
  readonly key: string;
  /** Only the columns some lookup allow lists, each masked by its grants. */
  readonly columns: readonly FieldColumn[];
  /** The rows a lookup allow reaches and no lookup deny matches. */
  readonly reaches: string;
  readonly roles: readonly string[];
};

/**
 * The lookup views of the compiled `lookup` branches. A lookup grant never
 * becomes a table policy, so a role that holds only `lookup` reads nothing from
 * the table itself; the view runs as its owner (a `security_barrier` view with
 * the grants' own helper calls as its filter) and shows the listed columns of
 * the rows a lookup allow reaches and no lookup deny matches. An allow without
 * `fields` lists every column, which is a read in all but name, so it is
 * reported.
 */
export function lookupViews(
  policy: Policy,
  ctx: RlsSqlContext,
  branches: readonly CompiledBranch[],
  warnings: string[],
): readonly LookupView[] {
  const byTable = new Map<string, CompiledBranch[]>();
  for (const branch of branches) {
    byTable.set(branch.table, [...(byTable.get(branch.table) ?? []), branch]);
  }
  const views: LookupView[] = [];
  for (const [table, grants] of byTable) {
    const allows = grants.filter(
      (branch) => branch.effect === "allow" && branch.fields?.length !== 0,
    );
    const denies = grants.filter((branch) => branch.effect === "deny");
    const resource = grants.find(
      (branch) => branch.resource !== undefined,
    )?.resource;
    if (allows.length === 0 || resource === undefined) {
      continue;
    }
    const key = policy.resources.get(resource)?.id ?? "id";
    const view = viewName(table, LOOKUP_VIEWS.view);
    const unlimited = allows.filter((branch) => branch.fields === undefined);
    let names: readonly string[];
    if (unlimited.length > 0) {
      warnings.push(
        `lookup view ${view}: ${unlimited.map((branch) => branch.label).join(", ")} hold ${resource}.lookup without fields, so the view shows every column; list the key and label in fields, or grant read`,
      );
      const all = schemaColumns(policy, resource);
      if (all === undefined) {
        throw configError(
          `PermDock CLI: a lookup grant without fields needs the ${resource} schema's JSON Schema (Standard JSON Schema) to list the columns of ${table}`,
        );
      }
      names = all;
    } else {
      names = [
        ...new Set(allows.flatMap((branch) => [...(branch.fields ?? [])])),
      ];
    }
    const listed = [key, ...names.filter((name) => name !== key)];
    const columns = listed.map((name): FieldColumn => {
      quoteIdent(name);
      return name === key
        ? { name }
        : { name, mask: maskSql(ctx, allows, denies, name) };
    });
    views.push({
      reaches: orSql(listed.map((name) => maskSql(ctx, allows, denies, name))),
      resource,
      table,
      view,
      key,
      columns,
      roles: grants.some((branch) => branch.roles.includes("anon"))
        ? ["anon", "authenticated"]
        : ["authenticated"],
    });
  }
  return views;
}

function selectList(lines: readonly string[]): string {
  return lines.map((line) => `  ${line}`).join(",\n");
}

function viewSql(view: LookupView): string {
  const targets = view.columns.map((column) =>
    column.mask === undefined
      ? quoteIdent(column.name)
      : `case when ${column.mask} then ${quoteIdent(column.name)} end as ${quoteIdent(column.name)}`,
  );
  const name = quoteQualified(view.view);
  return `-- lookup view over ${view.table}: ${view.columns.map((column) => column.name).join(", ")} for the rows a lookup grant reaches; it reads ${view.table} as its owner, so ${view.table} itself stays closed to a role that holds only lookup
create or replace view ${name} with (security_barrier = true) as
select
${selectList(targets)}
from ${quoteQualified(view.table)}
where ${view.reaches};
comment on view ${name} is ${quoteLiteral(`${FIELD_VIEWS.comment} lookup of ${view.table}`)};
revoke all on table ${name} from anon, authenticated, public;
grant select on table ${name} to ${view.roles.join(", ")};`;
}

/** The SQL of every lookup view. */
export function lookupViewsSql(views: readonly LookupView[]): string {
  return views.map(viewSql).join("\n\n");
}
