import type { EdgeRelation, ResourceNode } from "../core/permission-types.ts";
import type { RelatedCondition, RestrictedAncestors } from "./ast.ts";

import { assertSafeKey } from "../core/paths.ts";
import { DEFAULT_GROUP_DEPTH } from "../core/relations.ts";
import {
  expandRelation,
  groupEntries,
  isArrayRelation,
  isEdgeRelation,
  isFieldRelation,
  isPrincipalRelation,
  isSelfParented,
  isScopeEdgeGroups,
  restrictedFor,
} from "../core/resource-relations.ts";

/**
 * Postgres SQL as parts, so each compiler binds values and names columns its
 * own way: literal `text`, a bound `value`, the subject's id as text, or a
 * `column` of the row being filtered.
 */
export type GraphSqlPart =
  | { readonly text: string }
  | { readonly value: string | number | boolean }
  /**
   * Compared with an uncast column, so its index applies: render a bound
   * parameter or the column's type.
   */
  | { readonly subject: true }
  | { readonly column: string };

export type GraphSql = readonly GraphSqlPart[];

/** Where the graph lives in the database, as the `toWhere` compilers take it. */
export type RelationsMapping = {
  /** The table of each resource the graph reads; default the resource name. */
  readonly tables?: Readonly<Record<string, string>>;
  /**
   * A closure table (`resource`, `ancestor`, `descendant`, `depth`) such as the
   * one `permdock rls` keeps. Without it, parent walks are a bounded recursive
   * query over the resource's own table.
   */
  readonly closure?: string;
};

export type GraphSqlOptions = RelationsMapping & {
  readonly resources: ReadonlyMap<string, ResourceNode>;
  /**
   * Deepest walk the closure holds per resource; a resource absent here walks
   * its table. Default: the closure holds every resource.
   */
  readonly closureDepths?: Readonly<Record<string, number>>;
  /**
   * Ids of `resource` the subject holds `relation` on, in place of the inline
   * query (RLS calls its helper).
   */
  readonly holders?: (resource: string, relation: string) => GraphSql;
  /**
   * Ids of `scope` the subject holds a live membership in (RLS calls `select
   * <schema>.member_<scope>_ids()`).
   */
  readonly scopeMembers?: (scope: string) => GraphSql;
  /**
   * Ids of `resource` whose `relation` window covered `instant`, a row column,
   * in place of the inline query (RLS calls its `_at` helper).
   */
  readonly holdersAt?: (
    resource: string,
    relation: string,
    instant: GraphSql,
  ) => GraphSql;
  readonly permitted?: (resource: string, permission: string) => GraphSql;
  /**
   * Ids of `resource` whose `link` points into `targets`, in place of reading
   * its table (RLS calls a helper).
   */
  readonly linked?: (
    resource: string,
    link: string,
    targets: GraphSql,
  ) => GraphSql;
  readonly restrictedRows?: (resource: string) => GraphSql;
  /**
   * Qualifies a table or edge name before it is quoted, e.g. with a schema for
   * `search_path = ''`.
   */
  readonly qualify?: (table: string) => string;
  /**
   * Postgres type of a resource id. Absent, or `text`, keeps the text form the
   * ORM compilers use. RLS passes `rls.idTypes`, and then id columns are that
   * type already, so the SQL does not cast them to text.
   */
  readonly idType?: (resource: string) => string;
};

/** A Postgres identifier, schema-qualified names split on `.`. */
export function quoteSqlName(name: string): string {
  return name
    .split(".")
    .map((part) => {
      assertSafeKey(part, "sql identifier");
      if (part === "" || part.includes("\0")) {
        throw new Error(`PermDock: unsafe SQL identifier '${name}'`);
      }
      return `"${part.replaceAll('"', '""')}"`;
    })
    .join(".");
}

type Build = { readonly options: GraphSqlOptions; alias: number };

function idTypeOfBuild(build: Build, resource: string): string {
  return build.options.idType?.(resource) ?? "text";
}

/**
 * A resource id column. Typed columns are already that type, so they are not
 * cast.
 */
function asId(build: Build, resource: string, expr: string): string {
  const type = idTypeOfBuild(build, resource);
  return type === "text" ? `${expr}::text` : expr;
}

/**
 * A closure id is text. Cast it to the resource id type when that type is not
 * text.
 */
function fromClosure(build: Build, resource: string, expr: string): string {
  const type = idTypeOfBuild(build, resource);
  return type === "text" ? expr : `${expr}::${type}`;
}

function nullId(build: Build, resource: string): string {
  return `null::${idTypeOfBuild(build, resource)}`;
}

/** The cast on a filtered row's id column before it is compared with helper ids. */
function inCast(build: Build, resource: string): string {
  return idTypeOfBuild(build, resource) === "text" ? "::text" : "";
}

function text(value: string): GraphSqlPart {
  return { text: value };
}

function nextAlias(build: Build, prefix: string): string {
  build.alias += 1;
  return `${prefix}${String(build.alias)}`;
}

function nodeOf(build: Build, resource: string): ResourceNode {
  const node = build.options.resources.get(resource);
  if (node === undefined) {
    throw new Error(`PermDock: graph resource '${resource}' is not declared`);
  }
  return node;
}

function tableName(build: Build, name: string): string {
  return quoteSqlName(build.options.qualify?.(name) ?? name);
}

function tableOf(build: Build, resource: string): string {
  return tableName(build, build.options.tables?.[resource] ?? resource);
}

function col(alias: string, name: string): string {
  return `${alias}.${quoteSqlName(name)}`;
}

/**
 * The decision's clock; a `related` node with `at` passes the row's column
 * instead.
 */
const NOW: GraphSql = [{ text: "now()" }];

/** `column`'s window side holds at `instant`: started by then, or not yet ended. */
function windowSide(
  column: string,
  side: "starts" | "expires",
  instant: GraphSql,
): GraphSql {
  return [
    text(
      ` and (${column} is null or ${column} ${side === "starts" ? "<=" : ">"} `,
    ),
    ...instant,
    text(")"),
  ];
}

function edgeRowFilter(
  spec: EdgeRelation,
  alias: string,
  instant: GraphSql = NOW,
): GraphSql {
  const parts: GraphSqlPart[] = [];
  for (const [column, value] of Object.entries(spec.match ?? {})) {
    parts.push(text(` and ${col(alias, column)} = `), { value });
  }
  if (spec.startsAt !== undefined) {
    parts.push(...windowSide(col(alias, spec.startsAt), "starts", instant));
  }
  if (spec.expiresAt !== undefined) {
    parts.push(...windowSide(col(alias, spec.expiresAt), "expires", instant));
  }
  return parts;
}

function groupHolders(
  build: Build,
  resource: string,
  relation: string,
): GraphSql {
  return (
    build.options.holders?.(resource, relation) ??
    holderIds(build, resource, relation)
  );
}

/**
 * Who a row of the edge names, when it is not a group of the edge's own
 * resource.
 */
function edgeHolderFilter(
  build: Build,
  node: ResourceNode,
  spec: EdgeRelation,
  alias: string,
): GraphSql {
  const groups = spec.groups;
  if (groups === undefined) {
    const holder = col(
      alias,
      typeof spec.subject === "string" ? spec.subject : "user_id",
    );
    return [text(`${holder} = `), { subject: true }];
  }
  if (isScopeEdgeGroups(groups)) {
    const scopeQuery = build.options.scopeMembers?.(groups.scope) ?? [
      text(`select member_${groups.scope}_ids()`),
    ];
    const scopeArm: GraphSqlPart[] = [
      text(`(${col(alias, groups.subject)} in (`),
      ...scopeQuery,
      text("))"),
    ];
    if (spec.subject === false) {
      return scopeArm;
    }
    const holder = col(alias, spec.subject ?? "user_id");
    return [
      text(`((${holder} = `),
      { subject: true },
      text(") or "),
      ...scopeArm,
      text(")"),
    ];
  }
  const kind =
    groups.column === undefined ? undefined : col(alias, groups.column);
  const arms: GraphSql[] = [];
  if (spec.subject !== false) {
    const holder = col(alias, spec.subject ?? "user_id");
    arms.push(
      kind === undefined
        ? [text(`(${holder} = `), { subject: true }, text(")")]
        : [
            text("(("),
            ...(groups.direct === undefined
              ? [text(`${kind} is null`)]
              : [
                  text(`${kind} is null or ${kind} = `),
                  { value: groups.direct },
                ]),
            text(`) and ${holder} = `),
            { subject: true },
            text(")"),
          ],
    );
  }
  for (const group of groupEntries(spec)) {
    if (group.resource === node.name) {
      continue;
    }
    const id = `${asId(build, group.resource, col(alias, group.subject))} in (`;
    arms.push([
      ...(kind === undefined
        ? [text(`(${id}`)]
        : [text(`(${kind} = `), { value: group.resource }, text(` and ${id}`)]),
      ...groupHolders(build, group.resource, group.relation),
      text("))"),
    ]);
  }
  if (arms.length === 0) {
    return [text("false")];
  }
  const parts: GraphSqlPart[] = [text("(")];
  for (const [index, arm] of arms.entries()) {
    if (index > 0) {
      parts.push(text(" or "));
    }
    parts.push(...arm);
  }
  parts.push(text(")"));
  return parts;
}

/**
 * The nested-group step of an edge whose groups include its own resource: the
 * row names a group of `node`.
 */
function selfGroupWhere(
  spec: EdgeRelation,
  node: ResourceNode,
  subject: string,
  alias: string,
): GraphSql {
  const column =
    spec.groups !== undefined && !isScopeEdgeGroups(spec.groups)
      ? spec.groups.column
      : undefined;
  return column === undefined
    ? [text(`${subject} is not null`)]
    : [text(`${col(alias, column)} = `), { value: node.name }];
}

/**
 * One concrete relation's arm: `select <id>::text as id ...` for every instance
 * of `node` the subject holds `relation` on, through groups too. `instant` is
 * when the instance's own window must hold; nested groups are read at `now()`.
 */
function relationArm(
  build: Build,
  node: ResourceNode,
  relation: string,
  instant: GraphSql = NOW,
): GraphSql {
  const spec = node.relations[relation];
  if (isEdgeRelation(spec)) {
    const edge = tableName(build, spec.edge);
    const object = spec.object ?? `${node.name}_id`;
    const e = nextAlias(build, "e");
    const base: GraphSql = [
      text(
        `select ${asId(build, node.name, col(e, object))} as id from ${edge} ${e} where `,
      ),
      ...edgeHolderFilter(build, node, spec, e),
      ...edgeRowFilter(spec, e, instant),
    ];
    const self = groupEntries(spec).find(
      (group) => group.resource === node.name,
    );
    if (self === undefined) {
      return base;
    }
    const g = nextAlias(build, "g");
    const n = nextAlias(build, "e");
    const subject = col(n, self.subject);
    return [
      text(
        `select ${g}.id from (with recursive ${g}(id, level) as (select b.id, 0 from (`,
      ),
      ...base,
      text(
        `) b union select ${asId(build, node.name, col(n, object))}, ${g}.level + 1 from ${edge} ${n} join ${g} on ${asId(build, node.name, subject)} = ${g}.id where `,
      ),
      ...selfGroupWhere(spec, node, subject, n),
      text(` and ${g}.level < ${String(DEFAULT_GROUP_DEPTH)}`),
      ...edgeRowFilter(spec, n),
      text(`) select ${g}.id from ${g}) ${g}`),
    ];
  }
  const table = tableOf(build, node.name);
  const t = nextAlias(build, "t");
  const id = asId(build, node.name, col(t, node.id));
  if (isPrincipalRelation(spec)) {
    const parts: GraphSqlPart[] = [
      text(
        `select ${id} as id from ${table} ${t} where ${col(t, spec.principal)} = `,
      ),
      { subject: true },
    ];
    const startsAt = spec.period?.startsAt;
    if (startsAt !== undefined) {
      parts.push(...windowSide(col(t, startsAt), "starts", instant));
    }
    const expiresAt = spec.period?.expiresAt;
    if (expiresAt !== undefined) {
      parts.push(...windowSide(col(t, expiresAt), "expires", instant));
    }
    return parts;
  }
  if (isArrayRelation(spec)) {
    const column = col(t, spec.array);
    if (spec.group === undefined) {
      return [
        text(`select ${id} as id from ${table} ${t} where `),
        { subject: true },
        text(` = any(${column})`),
      ];
    }
    const arrayExpr =
      idTypeOfBuild(build, spec.group.resource) === "text"
        ? `${column}::text[]`
        : column;
    return [
      text(
        `select ${id} as id from ${table} ${t} where ${arrayExpr} && array(`,
      ),
      ...groupHolders(build, spec.group.resource, spec.group.relation),
      text(")"),
    ];
  }
  if (isFieldRelation(spec) && spec.memberOf === undefined) {
    return [
      text(
        `select ${id} as id from ${table} ${t} where ${col(t, spec.field)} = `,
      ),
      { subject: true },
    ];
  }
  throw new Error(
    `PermDock: relation '${relation}' on ${node.name} has no graph SQL form`,
  );
}

function holderIds(
  build: Build,
  resource: string,
  relation: string,
  instant: GraphSql = NOW,
): GraphSql {
  const node = nodeOf(build, resource);
  const arms = expandRelation(node, relation).map((name) =>
    relationArm(build, node, name, instant),
  );
  if (arms.length === 0) {
    return [text(`select ${nullId(build, resource)} as id where false`)];
  }
  const out: GraphSqlPart[] = [];
  for (const [index, arm] of arms.entries()) {
    if (index > 0) {
      out.push(text(" union "));
    }
    out.push(...arm);
  }
  return out;
}

/**
 * One concrete relation's arm, for helpers that guard each arm by the relation
 * asked for. `instant` replaces `now()` in the instance's own window.
 */
export function relationArmSql(
  resource: string,
  relation: string,
  options: GraphSqlOptions,
  instant: GraphSql = NOW,
): GraphSql {
  const build: Build = { options, alias: 0 };
  return relationArm(build, nodeOf(build, resource), relation, instant);
}

/**
 * A query of one text column `id`: the instances of `resource` the subject
 * holds `relation` on, after `includes` and groups.
 */
export function holderIdsSql(
  resource: string,
  relation: string,
  options: GraphSqlOptions,
): GraphSql {
  return holderIds({ options, alias: 0 }, resource, relation);
}

function heldIds(build: Build, condition: RelatedCondition): GraphSql {
  if (condition.permission !== undefined) {
    const permitted = build.options.permitted;
    if (permitted === undefined) {
      throw new Error(
        `PermDock: inherit(${condition.permission}) has no query form outside generated RLS`,
      );
    }
    return permitted(condition.resource, condition.permission);
  }
  if (condition.ids === undefined && condition.at !== undefined) {
    const instant: GraphSql = [{ column: condition.at }];
    return (
      build.options.holdersAt?.(
        condition.resource,
        condition.relation,
        instant,
      ) ?? holderIds(build, condition.resource, condition.relation, instant)
    );
  }
  if (condition.ids === undefined) {
    return groupHolders(build, condition.resource, condition.relation);
  }
  if (condition.ids.length === 0) {
    return [
      text(`select ${nullId(build, condition.resource)} as id where false`),
    ];
  }
  const cast = `::${idTypeOfBuild(build, condition.resource)}`;
  const parts: GraphSqlPart[] = [text("select v.id from (values ")];
  for (const [index, id] of condition.ids.entries()) {
    parts.push(
      text(index === 0 ? "(" : ", ("),
      { value: id },
      text(`${cast})`),
    );
  }
  parts.push(text(") as v(id)"));
  return parts;
}

/**
 * Instances of the condition's resource at or below the held ones, within its
 * depth and never through a restricted child.
 */
function reached(build: Build, condition: RelatedCondition): GraphSql {
  const held = heldIds(build, condition);
  if (condition.depth === 0) {
    return held;
  }
  const node = nodeOf(build, condition.resource);
  if (!isSelfParented(node) || node.parent === undefined) {
    throw new Error(
      `PermDock: '${condition.resource}' is not self-parented, so a related walk of depth ${String(condition.depth)} has no SQL form`,
    );
  }
  const { closure, closureDepths } = build.options;
  if (
    closure !== undefined &&
    (closureDepths === undefined ||
      closureDepths[condition.resource] !== undefined)
  ) {
    const c = nextAlias(build, "c");
    const cap = closureDepths?.[condition.resource];
    const depth =
      cap !== undefined && condition.depth >= cap
        ? ""
        : ` and ${c}.depth <= ${String(condition.depth)}`;
    // Cast the RHS to text, never `c.ancestor`, so `(resource, ancestor, depth)` stays indexable.
    if (idTypeOfBuild(build, condition.resource) === "text") {
      return [
        text(
          `select ${fromClosure(build, condition.resource, `${c}.descendant`)} as id from ${quoteSqlName(closure)} ${c} where ${c}.resource = `,
        ),
        { value: condition.resource },
        text(`${depth} and ${c}.ancestor in (`),
        ...held,
        text(")"),
      ];
    }
    const h = nextAlias(build, "h");
    return [
      text(
        `select ${fromClosure(build, condition.resource, `${c}.descendant`)} as id from ${quoteSqlName(closure)} ${c} where ${c}.resource = `,
      ),
      { value: condition.resource },
      text(`${depth} and ${c}.ancestor in (select (${h}.id)::text from (`),
      ...held,
      text(`) ${h}(id))`),
    ];
  }
  const d = nextAlias(build, "d");
  const t = nextAlias(build, "t");
  const stop = restrictedFor(node, "parent");
  const restricted =
    stop === undefined ? "" : ` and ${col(t, stop)} is not true`;
  return [
    text(
      `select ${d}.id from (with recursive ${d}(id, level) as (select h.id, 0 from (`,
    ),
    ...held,
    text(
      `) h union select ${asId(build, node.name, col(t, node.id))}, ${d}.level + 1 from ${tableOf(build, node.name)} ${t} join ${d} on ${asId(build, node.name, col(t, node.parent.field))} = ${d}.id where ${d}.level < ${String(condition.depth)}${restricted}) select ${d}.id from ${d}) ${d}`,
    ),
  ];
}

/**
 * Ids the row's `field` may hold: the reached instances, carried back over each
 * link hop.
 */
function targets(build: Build, condition: RelatedCondition): GraphSql {
  let set = reached(build, condition);
  const hops = condition.hops ?? [];
  for (let index = hops.length - 1; index >= 1; index -= 1) {
    const from = hops[index - 1];
    const hop = hops[index];
    if (from === undefined || hop === undefined) {
      /* v8 ignore next */
      break;
    }
    const custom = build.options.linked?.(from.resource, hop.link, set);
    if (custom !== undefined) {
      set = custom;
      continue;
    }
    const node = nodeOf(build, from.resource);
    const link = Object.hasOwn(node.links, hop.link)
      ? node.links[hop.link]
      : undefined;
    if (link === undefined) {
      throw new Error(`PermDock: '${from.resource}' has no link '${hop.link}'`);
    }
    const t = nextAlias(build, "t");
    set = [
      text(
        `select ${asId(build, node.name, col(t, node.id))} as id from ${tableOf(build, node.name)} ${t} where ${asId(build, link.resource, col(t, link.field))} in (`,
      ),
      ...set,
      text(")"),
    ];
  }
  return set;
}

/**
 * The ids the row's field may hold for `condition` to match, as one text column
 * `id`.
 */
export function relatedTargetsSql(
  condition: RelatedCondition,
  options: GraphSqlOptions,
): GraphSql {
  return targets({ options, alias: 0 }, condition);
}

function closedRows(build: Build, above: RestrictedAncestors): GraphSql {
  const custom = build.options.restrictedRows?.(above.resource);
  if (custom !== undefined) {
    return custom;
  }
  const node = nodeOf(build, above.resource);
  const table = tableOf(build, node.name);
  const span = above.depth - 1;
  const { closure, closureDepths } = build.options;
  const cap = closureDepths?.[above.resource];
  if (
    closure !== undefined &&
    (closureDepths === undefined || (cap !== undefined && cap >= span))
  ) {
    const c = nextAlias(build, "c");
    const a = nextAlias(build, "a");
    const q = nextAlias(build, "q");
    const ancestorRef =
      idTypeOfBuild(build, above.resource) === "text"
        ? asId(build, above.resource, col(a, above.id))
        : `(${asId(build, above.resource, col(a, above.id))})::text`;
    return [
      text(
        `select ${fromClosure(build, above.resource, `${c}.descendant`)} as id from ${quoteSqlName(closure)} ${c} join ${table} ${a} on ${c}.ancestor = ${ancestorRef} where ${c}.resource = `,
      ),
      { value: above.resource },
      text(
        ` and ${c}.depth <= ${String(span)} and (${col(a, above.field)} is true or (${c}.depth = ${String(span)} and exists (select 1 from ${table} ${q} where ${col(q, above.id)} = ${col(a, above.parent)})))`,
      ),
    ];
  }
  const d = nextAlias(build, "d");
  const r = nextAlias(build, "r");
  const t = nextAlias(build, "t");
  const u = nextAlias(build, "t");
  const v = nextAlias(build, "t");
  const w = nextAlias(build, "t");
  const q = nextAlias(build, "q");
  return [
    text(
      `select ${d}.id from (with recursive ${d}(id, level) as (select ${asId(build, above.resource, col(t, above.id))}, 0 from ${table} ${t} where ${col(t, above.field)} is true union select ${asId(build, above.resource, col(u, above.id))}, ${d}.level + 1 from ${table} ${u} join ${d} on ${asId(build, above.resource, col(u, above.parent))} = ${d}.id where ${d}.level < ${String(span)}) select ${d}.id from ${d}) ${d} union select ${asId(build, above.resource, col(w, above.id))} from ${table} ${w} where ${asId(build, above.resource, col(w, above.id))} not in (select ${r}.id from (with recursive ${r}(id, level) as (select ${asId(build, above.resource, col(v, above.id))}, 0 from ${table} ${v} where ${col(v, above.parent)} is null or not exists (select 1 from ${table} ${q} where ${col(q, above.id)} = ${col(v, above.parent)}) union select ${asId(build, above.resource, col(t, above.id))}, ${r}.level + 1 from ${table} ${t} join ${r} on ${asId(build, above.resource, col(t, above.parent))} = ${r}.id where ${r}.level < ${String(span)}) select ${r}.id from ${r}) ${r})`,
    ),
  ];
}

export function restrictedRowsSql(
  above: RestrictedAncestors,
  options: GraphSqlOptions,
): GraphSql {
  return closedRows({ options, alias: 0 }, above);
}

/**
 * Whether the row's restricted column keeps it out of `condition` whatever the
 * graph says.
 */
export function relatedRowGuard(
  condition: RelatedCondition,
): string | undefined {
  const hopped = condition.hops !== undefined && condition.hops.length > 0;
  return (condition.parent === true || hopped) &&
    condition.restricted !== undefined
    ? condition.restricted
    : undefined;
}

/**
 * `condition` as a boolean over the filtered row that is never NULL: the row's
 * field is among the reached ids, and with `parent` or `hops` the row is not
 * restricted.
 */
export function relatedSql(
  condition: RelatedCondition,
  options: GraphSqlOptions,
): GraphSql {
  const build: Build = { options, alias: 0 };
  const parts: GraphSqlPart[] = [
    text("coalesce("),
    { column: condition.field },
    text(`${inCast(build, condition.resource)} in (`),
    ...targets(build, condition),
    text("), false)"),
  ];
  const guard = relatedRowGuard(condition);
  const above = condition.restrictedAncestors;
  if (guard === undefined && above === undefined) {
    return parts;
  }
  const out: GraphSqlPart[] = [text("("), ...parts];
  if (guard !== undefined) {
    out.push(text(" and "), { column: guard }, text(" is not true"));
  }
  if (above !== undefined) {
    out.push(
      text(" and ("),
      { column: above.parent },
      text(" is null or "),
      { column: above.parent },
      text(`${inCast(build, above.resource)} not in (`),
      ...closedRows(build, above),
      text("))"),
    );
  }
  out.push(text(")"));
  return out;
}

/**
 * Renders parts to one SQL string: `placeholder(n)` names the n-th bound value
 * (from 1), `column` names a row column, and the subject id binds as a value.
 */
export function renderGraphSql(
  parts: GraphSql,
  render: {
    readonly subject: string;
    readonly placeholder: (index: number) => string;
    readonly column: (name: string) => string;
  },
): { readonly sql: string; readonly values: readonly unknown[] } {
  let sql = "";
  const values: unknown[] = [];
  for (const part of parts) {
    if ("text" in part) {
      sql += part.text;
    } else if ("column" in part) {
      sql += render.column(part.column);
    } else {
      values.push("subject" in part ? render.subject : part.value);
      sql += render.placeholder(values.length);
    }
  }
  return { sql, values };
}
