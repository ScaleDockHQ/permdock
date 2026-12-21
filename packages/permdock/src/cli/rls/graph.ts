import type {
  Condition,
  RelatedCondition,
  RelatedHop,
  RestrictedAncestors,
} from "../../conditions/ast.ts";
import type { Policy, ResourceNode } from "../../index.ts";
import type { RlsSqlContext } from "../sql/context.ts";

import {
  relationArmSql,
  restrictedRowsSql,
} from "../../conditions/graph-sql.ts";
import {
  inheritCondition,
  relationCondition,
} from "../../core/grantee-conditions.ts";
import { flattenGrantee } from "../../core/grantee.ts";
import {
  expandRelation,
  groupEntries,
  isArrayRelation,
  isEdgeRelation,
  isFieldRelation,
  isPrincipalRelation,
  isSelfParented,
  restrictedFor,
} from "../../core/resource-relations.ts";
import { scopeList } from "../../core/scopes.ts";
import { qualifySqlTable } from "../../core/sql.ts";
import { configError } from "../core/errors.ts";
import { activeUserSql } from "../sql/active.ts";
import { idTypeOf } from "../sql/columns.ts";
import {
  CLOSURE,
  graphAtHelper,
  graphHelper,
  graphSqlName,
  graphSqlText,
  linkHelper,
  restrictedHelper,
} from "../sql/names.ts";
import {
  helperSchema,
  qualified,
  quoteIdent,
  quoteLiteral,
  quoteQualified,
} from "../sql/quote.ts";
import { subjectIdSql } from "../sql/subject.ts";
import { memoizedSetofSql, memoizes } from "./helper-bodies.ts";
import { memoUserSql } from "./interactive-only.ts";

function tableFor(
  resource: string,
  tables: Readonly<Record<string, string>> | undefined,
): string {
  return tables?.[resource] ?? resource;
}

/**
 * One resource the graph grants read: the relations they name, the links they
 * cross and, when they walk it, the closure depth.
 */
export type GraphResource = {
  readonly node: ResourceNode;
  /** Relations asked for, as grants and groups name them (before `includes`). */
  readonly relations: ReadonlySet<string>;
  /** Links a hop follows out of this resource. */
  readonly links: ReadonlySet<string>;
  /** Relations a grant reads at a row's instant (`relation(..., { at })`). */
  readonly timed: ReadonlySet<string>;
  /** Deepest `depth` any grant walks; absent when no grant walks the resource. */
  readonly closure?: number;
  readonly restrictedAncestors?: RestrictedAncestors;
};

export type GraphPlan = ReadonlyMap<string, GraphResource>;

type PlanEntry = {
  node: ResourceNode;
  relations: Set<string>;
  links: Set<string>;
  timed: Set<string>;
  closure?: number;
  restrictedAncestors?: RestrictedAncestors;
};

/** Every `related` node inside a condition tree. */
function relatedIn(condition: Condition): readonly RelatedCondition[] {
  if (condition.op === "related") {
    return [condition];
  }
  if (condition.op === "and" || condition.op === "or") {
    return condition.conditions.flatMap((item) => relatedIn(item));
  }
  if (condition.op === "not") {
    return relatedIn(condition.condition);
  }
  return [];
}

/**
 * Every `related` condition the policy's grants compile to, with the resource
 * graph they need, groups included.
 */
export function graphPlan(policy: Policy): GraphPlan {
  const scopes = scopeList(policy.scopes);
  const plan = new Map<string, PlanEntry>();
  const entryFor = (node: ResourceNode): PlanEntry => {
    const entry = plan.get(node.name) ?? {
      node,
      relations: new Set<string>(),
      links: new Set<string>(),
      timed: new Set<string>(),
    };
    plan.set(node.name, entry);
    return entry;
  };
  const addRelation = (node: ResourceNode, relation: string): void => {
    const entry = entryFor(node);
    if (entry.relations.has(relation)) {
      return;
    }
    entry.relations.add(relation);
    for (const name of expandRelation(node, relation)) {
      const spec = node.relations[name];
      if (isArrayRelation(spec) && spec.group !== undefined) {
        const target = policy.resources.get(spec.group.resource);
        if (target !== undefined && target.name !== node.name) {
          addRelation(target, spec.group.relation);
        }
        continue;
      }
      if (!isEdgeRelation(spec) || spec.groups === undefined) {
        continue;
      }
      for (const { resource, relation: groupRelation } of groupEntries(spec)) {
        const target = policy.resources.get(resource);
        if (target !== undefined && target.name !== node.name) {
          addRelation(target, groupRelation);
        }
      }
    }
  };
  const addLinks = (hops: readonly RelatedHop[]): void => {
    for (let index = 1; index < hops.length; index += 1) {
      const from = policy.resources.get(hops[index - 1]?.resource ?? "");
      const hop = hops[index];
      if (from !== undefined && hop !== undefined) {
        entryFor(from).links.add(hop.link);
      }
    }
  };
  const addAbove = (above: RestrictedAncestors | undefined): void => {
    const node =
      above === undefined ? undefined : policy.resources.get(above.resource);
    if (above === undefined || node === undefined) {
      return;
    }
    const entry = entryFor(node);
    entry.closure = Math.max(entry.closure ?? 0, above.depth);
    entry.restrictedAncestors = above;
  };
  const addRelated = (condition: RelatedCondition): void => {
    const node = policy.resources.get(condition.resource);
    if (node === undefined) {
      return;
    }
    addRelation(node, condition.relation);
    const entry = entryFor(node);
    if (condition.at !== undefined) {
      entry.timed.add(condition.relation);
    }
    if (condition.depth > 0 && isSelfParented(node)) {
      entry.closure = Math.max(entry.closure ?? 0, condition.depth);
    }
    addLinks(condition.hops ?? []);
    addAbove(condition.restrictedAncestors);
  };
  for (const grant of policy.grants) {
    const row = policy.resources.get(grant.permission.resource);
    // approval.excludes reads a plain relation through permitted_<resource>_ids.
    if (grant.approval !== undefined && grant.approval !== "human") {
      for (const item of grant.approval.excludes ?? []) {
        const node = policy.resources.get(item.resource);
        if (node !== undefined && item.through === undefined) {
          addRelation(node, item.relation);
        }
      }
    }
    for (const item of flattenGrantee(grant.to)) {
      if (item.kind === "inherit") {
        const inherited = inheritCondition(item, row, policy.resources);
        addLinks(inherited?.hops ?? []);
        addAbove(inherited?.restrictedAncestors);
        continue;
      }
      if (item.kind !== "relation") {
        continue;
      }
      const condition = relationCondition(item, row, scopes, {
        resources: policy.resources,
      });
      if (condition?.op === "related") {
        addRelated(condition);
      }
    }
  }
  // A level (`resource(…, { levels })`) may read the graph too, through a
  // `related` condition such as `relationshipLevels`' manager chain.
  for (const levels of Object.values(policy.levels ?? {})) {
    for (const condition of Object.values(levels)) {
      for (const related of relatedIn(condition)) {
        addRelated(related);
      }
    }
  }
  return plan;
}

/** The closure depth per walked resource, as `RlsSqlContext.graph` carries it. */
export function closureDepths(
  plan: GraphPlan,
): Readonly<Record<string, number>> {
  const out: Record<string, number> = {};
  for (const [name, entry] of plan) {
    if (entry.closure !== undefined) {
      out[name] = entry.closure;
    }
  }
  return out;
}

/**
 * The `permitted_<resource>_ids(relation)` arm for one concrete relation: ids
 * of `resource` the subject holds it on, directly or through a group. `asked`
 * are the relation names that include it, so a call for any of them (or for
 * all, with null) reads this arm.
 */
function relationArm(
  ctx: RlsSqlContext,
  plan: GraphPlan,
  node: ResourceNode,
  relation: string,
  asked: readonly string[],
  tables: Readonly<Record<string, string>> | undefined,
  instant?: string,
): string {
  const spec = node.relations[relation];
  if (
    !isEdgeRelation(spec) &&
    !isPrincipalRelation(spec) &&
    !isArrayRelation(spec) &&
    (!isFieldRelation(spec) || spec.memberOf !== undefined)
  ) {
    throw configError(
      `PermDock CLI: relation '${relation}' on ${node.name} is not a graph relation RLS can compile`,
    );
  }
  const guard =
    asked.length === 1
      ? `(p_relation is null or p_relation = ${quoteLiteral(asked[0] ?? relation)})`
      : `(p_relation is null or p_relation in (${asked.map(quoteLiteral).join(", ")}))`;
  const body = graphSqlText(
    relationArmSql(
      node.name,
      relation,
      {
        resources: new Map([...plan].map(([name, item]) => [name, item.node])),
        ...(tables === undefined ? {} : { tables }),
        qualify: qualifySqlTable,
        idType: (resource) => idTypeOf(ctx, resource),
        holders: (resource, groupRelation) => [
          {
            text: `select ${qualified(ctx, graphHelper(resource))}(${quoteLiteral(groupRelation)})`,
          },
        ],
        scopeMembers: (scope) => [
          { text: `select ${qualified(ctx, `member_${scope}_ids`)}()` },
        ],
      },
      instant === undefined ? undefined : [{ text: instant }],
    ),
    ctx,
  );
  const active = activeUserSql(ctx)
    .map((part) => ` and ${part}`)
    .join("");
  return `  select a.id from (${body}) a\n  where ${guard}${active}`;
}

function permittedSql(
  ctx: RlsSqlContext,
  plan: GraphPlan,
  entry: GraphResource,
  tables: Readonly<Record<string, string>> | undefined,
): string {
  const fn = qualified(ctx, graphHelper(entry.node.name));
  const asked = [...entry.relations].toSorted();
  const concrete = [
    ...new Set(asked.flatMap((name) => expandRelation(entry.node, name))),
  ].toSorted();
  const arms = concrete.map((relation) =>
    relationArm(
      ctx,
      plan,
      entry.node,
      relation,
      asked.filter((name) =>
        expandRelation(entry.node, name).includes(relation),
      ),
      tables,
    ),
  );
  const idType = idTypeOf(ctx, entry.node.name);
  if (arms.length === 0) {
    arms.push(`  select null::${idType} where false`);
  }
  const query = arms.join("\n  union\n");
  const comment = `-- ${entry.node.name}: ids the subject holds a relation on (all relations when p_relation is null)`;
  const grants = `revoke execute on function ${fn}(text) from public, anon;
grant execute on function ${fn}(text) to authenticated;`;
  if (memoizes(ctx)) {
    return `${comment}
${memoizedSetofSql({
  fn,
  param: "p_relation text",
  returns: `setof ${idType}`,
  idType,
  scope: `rel.${entry.node.name}`,
  keySql: "coalesce(p_relation, '')",
  userSql: memoUserSql(ctx, subjectIdSql(ctx)),
  query,
  ...(ctx.memo === undefined ? {} : { api: ctx.memo }),
  ...(ctx.memoSpan === undefined ? {} : { span: ctx.memoSpan }),
  grants,
})}`;
  }
  return `${comment}
create or replace function ${fn}(p_relation text)
returns setof ${idType}
language sql
stable
security definer
cost 1000
set search_path = ''
as $$
${query}
$$;
${grants}`;
}

/**
 * `permitted_<resource>_ids_at(relation, at)`: ids of `resource` whose relation
 * window covered `at`, for grants that read a row's instant. Never memoized,
 * since each row passes its own instant.
 */
function permittedAtSql(
  ctx: RlsSqlContext,
  plan: GraphPlan,
  entry: GraphResource,
  tables: Readonly<Record<string, string>> | undefined,
): string {
  const fn = qualified(ctx, graphAtHelper(entry.node.name));
  const asked = [...entry.timed].toSorted();
  const concrete = [
    ...new Set(asked.flatMap((name) => expandRelation(entry.node, name))),
  ].toSorted();
  const arms = concrete.map((relation) =>
    relationArm(
      ctx,
      plan,
      entry.node,
      relation,
      asked.filter((name) =>
        expandRelation(entry.node, name).includes(relation),
      ),
      tables,
      "p_at",
    ),
  );
  const idType = idTypeOf(ctx, entry.node.name);
  return `-- ${entry.node.name}: ids whose relation window covered p_at (a row's own timestamp)
create or replace function ${fn}(p_relation text, p_at timestamptz)
returns setof ${idType}
language sql
stable
security definer
cost 1000
set search_path = ''
as $$
${arms.join("\n  union\n")}
$$;
revoke execute on function ${fn}(text, timestamptz) from public, anon;
grant execute on function ${fn}(text, timestamptz) to authenticated;`;
}

/**
 * `permdock_link_<resource>_<link>(ids)`: ids of `resource` whose link points
 * into `ids`, read past the table's own policies.
 */
function linkSql(
  ctx: RlsSqlContext,
  node: ResourceNode,
  link: string,
  tables: Readonly<Record<string, string>> | undefined,
): string {
  const spec = Object.hasOwn(node.links, link) ? node.links[link] : undefined;
  if (spec === undefined) {
    throw configError(`PermDock CLI: ${node.name} has no link '${link}'`);
  }
  const fn = qualified(ctx, linkHelper(node.name, link));
  const sourceType = idTypeOf(ctx, node.name);
  const targetType = idTypeOf(ctx, spec.resource);
  return `-- ${node.name}.${link}: rows whose ${spec.field} points at one of the given ${spec.resource} ids
create or replace function ${fn}(p_ids ${targetType}[])
returns setof ${sourceType}
language sql
stable
security definer
cost 1000
set search_path = ''
as $$
  select t.${quoteIdent(node.id)} from ${quoteQualified(tableFor(node.name, tables))} t
  where t.${quoteIdent(spec.field)} = any(p_ids)
$$;
revoke execute on function ${fn}(${targetType}[]) from public, anon;
grant execute on function ${fn}(${targetType}[]) to authenticated;`;
}

function closureTableSql(ctx: RlsSqlContext): string {
  const table = qualified(ctx, CLOSURE.table);
  return `-- the object graph: one row per (ancestor, descendant) within each walked resource's depth,
-- never crossing a restricted row; kept current by statement triggers on each self-parented table
create table if not exists ${table} (
  resource text not null,
  ancestor text not null,
  descendant text not null,
  depth integer not null check (depth >= 0),
  primary key (resource, descendant, ancestor)
);
create index if not exists ${quoteIdent(`${CLOSURE.table}_ancestor`)} on ${table} (resource, ancestor, depth) include (descendant);
alter table ${table} enable row level security;
revoke all on table ${table} from anon, authenticated, public;
grant select on table ${table} to authenticated;`;
}

function closureObjectsSql(
  ctx: RlsSqlContext,
  entry: GraphResource,
  depth: number,
  tables: Readonly<Record<string, string>> | undefined,
): string {
  const { node } = entry;
  const parent = node.parent;
  if (parent === undefined) {
    return "";
  }
  const name = node.name;
  const sqlName = graphSqlName(name) ?? name;
  const closure = qualified(ctx, CLOSURE.table);
  const table = quoteQualified(tableFor(name, tables));
  const id = quoteIdent(node.id);
  const up = quoteIdent(parent.field);
  const restricted = restrictedFor(node, "parent");
  const stop =
    restricted === undefined
      ? "false"
      : `coalesce(t.${quoteIdent(restricted)}, false)`;
  const stopParent =
    restricted === undefined
      ? "false"
      : `coalesce(p.${quoteIdent(restricted)}, false)`;
  const refresh = qualified(ctx, `${CLOSURE.table}_${sqlName}`);
  const changed = qualified(ctx, `${CLOSURE.table}_${sqlName}_changed`);
  const literal = quoteLiteral(name);
  const idType = idTypeOf(ctx, name);
  const graphCall = `${qualified(ctx, graphHelper(name))}(null)`;
  const ancestorMatch =
    idType === "text"
      ? `ancestor in (select ${graphCall})`
      : `ancestor in (select (g.id)::text from ${graphCall} g(id))`;
  // The array is cast, not the column, so the primary key and the parent index apply.
  const typed = (array: string): string =>
    idType === "text" ? array : `${array}::${idType}[]`;
  const restrictedChanged =
    restricted === undefined
      ? ""
      : ` or n.${quoteIdent(restricted)} is distinct from o.${quoteIdent(restricted)}`;
  const trigger = (suffix: string): string =>
    quoteIdent(`${CLOSURE.table}_${sqlName}_${suffix}`);
  const reach =
    restricted === undefined
      ? `rows reach their ancestors up to depth ${String(depth)}`
      : `rows reach their ancestors up to depth ${String(depth)}, stopping at a restricted row`;
  return `-- ${name}: ${reach}
drop policy if exists ${quoteIdent(`${CLOSURE.table}_${sqlName}`)} on ${closure};
create policy ${quoteIdent(`${CLOSURE.table}_${sqlName}`)} on ${closure}
  for select to authenticated
  using (resource = ${literal} and ${ancestorMatch});
create or replace function ${refresh}(p_ids text[])
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_cycle text;
  v_affected text[];
begin
  with recursive walk(start, next, path) as (
    select t.${id}, t.${up}, array[t.${id}::text]
    from ${table} t
    where t.${id} = any(${typed("p_ids")})
    union all
    select walk.start, t.${up}, walk.path || t.${id}::text
    from walk join ${table} t on t.${id} = walk.next
    where not (walk.next::text = any(walk.path))
  )
  select walk.start::text into v_cycle
  from walk
  where walk.next::text = any(walk.path)
  limit 1;
  if v_cycle is not null then
    raise exception 'permdock: % % is its own ancestor', ${literal}, v_cycle
      using errcode = 'check_violation';
  end if;
  with recursive down(id, level) as (
    select t.${id}, 0
    from ${table} t
    where t.${id} = any(${typed("p_ids")}) or t.${up} = any(${typed("p_ids")})
    union
    select t.${id}, down.level + 1
    from down join ${table} t on t.${up} = down.id
    where down.level < ${String(depth)}
  )
  select coalesce(array_agg(distinct down.id::text), '{}') into v_affected from down;
  delete from ${closure} c
  where c.resource = ${literal}
    and (c.descendant = any(p_ids) or c.descendant = any(v_affected));
  insert into ${closure} (resource, ancestor, descendant, depth)
  with recursive walk(descendant, ancestor, parent, depth, stop) as (
    select t.${id}::text, t.${id}, t.${up}, 0, ${stop}
    from ${table} t
    where t.${id} = any(${typed("v_affected")})
    union all
    select walk.descendant, p.${id}, p.${up}, walk.depth + 1, ${stopParent}
    from walk join ${table} p on p.${id} = walk.parent
    where not walk.stop and walk.depth < ${String(depth)}
  )
  select ${literal}, walk.ancestor::text, walk.descendant, walk.depth from walk
  on conflict do nothing;
end
$$;
revoke execute on function ${refresh}(text[]) from public, anon, authenticated;
create or replace function ${changed}()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'TRUNCATE' then
    delete from ${closure} where resource = ${literal};
  elsif tg_op = 'INSERT' then
    perform ${refresh}(array(select n.${id}::text from new_rows n));
  elsif tg_op = 'DELETE' then
    perform ${refresh}(array(select o.${id}::text from old_rows o));
  else
    perform ${refresh}(array(
      select n.${id}::text
      from new_rows n left join old_rows o on o.${id} = n.${id}
      where o.${id} is null or n.${up} is distinct from o.${up}${restrictedChanged}
      union
      select o.${id}::text
      from old_rows o left join new_rows n on n.${id} = o.${id}
      where n.${id} is null
    ));
  end if;
  return null;
end
$$;
revoke execute on function ${changed}() from public, anon, authenticated;
drop trigger if exists ${trigger("insert")} on ${table};
create trigger ${trigger("insert")} after insert on ${table}
  referencing new table as new_rows
  for each statement execute function ${changed}();
drop trigger if exists ${trigger("update")} on ${table};
create trigger ${trigger("update")} after update on ${table}
  referencing old table as old_rows new table as new_rows
  for each statement execute function ${changed}();
drop trigger if exists ${trigger("delete")} on ${table};
create trigger ${trigger("delete")} after delete on ${table}
  referencing old table as old_rows
  for each statement execute function ${changed}();
drop trigger if exists ${trigger("truncate")} on ${table};
create trigger ${trigger("truncate")} after truncate on ${table}
  for each statement execute function ${changed}();`;
}

/**
 * One statement per walked table that fills the closure from the rows already
 * stored. It is data, so it belongs in the seeds migration. `rls.seeds: 'view'`
 * has no data migration, and the triggers fill the closure from later writes.
 */
export function closureBackfillSql(
  ctx: RlsSqlContext,
  plan: GraphPlan,
  tables: Readonly<Record<string, string>> | undefined,
): string {
  if (ctx.seeds === "view") {
    return "";
  }
  const lines = dependencyOrder(plan).flatMap((entry) => {
    const { node } = entry;
    if (entry.closure === undefined || node.parent === undefined) {
      return [];
    }
    const sqlName = graphSqlName(node.name) ?? node.name;
    const refresh = qualified(ctx, `${CLOSURE.table}_${sqlName}`);
    const table = quoteQualified(tableFor(node.name, tables));
    const id = quoteIdent(node.id);
    return [`select ${refresh}(array(select t.${id}::text from ${table} t));`];
  });
  return lines.length === 0
    ? ""
    : `-- closure backfill: one pass over each walked table after its triggers exist\n${lines.join("\n")}\n`;
}

function restrictedRowsHelperSql(
  ctx: RlsSqlContext,
  plan: GraphPlan,
  entry: GraphResource,
  tables: Readonly<Record<string, string>> | undefined,
): string {
  const above = entry.restrictedAncestors;
  if (above === undefined) {
    return "";
  }
  const fn = qualified(ctx, restrictedHelper(entry.node.name));
  const body = graphSqlText(
    restrictedRowsSql(above, {
      resources: new Map([...plan].map(([name, item]) => [name, item.node])),
      ...(tables === undefined ? {} : { tables }),
      qualify: qualifySqlTable,
      idType: (resource) => idTypeOf(ctx, resource),
      closure: `${helperSchema(ctx)}.${CLOSURE.table}`,
      closureDepths: closureDepths(plan),
    }),
    ctx,
  );
  return `-- ${entry.node.name}: rows a stopped link does not reach below: restricted, under a restricted row within ${String(above.depth - 1)} levels, or deeper
create or replace function ${fn}()
returns setof ${idTypeOf(ctx, entry.node.name)}
language sql
stable
security definer
cost 1000
set search_path = ''
as $$
  ${body}
$$;
revoke execute on function ${fn}() from public, anon;
grant execute on function ${fn}() to authenticated;`;
}

/** Group resources a resource's asked relations name, other than itself. */
function groupTargets(entry: GraphResource): readonly string[] {
  const out = new Set<string>();
  for (const asked of entry.relations) {
    for (const name of expandRelation(entry.node, asked)) {
      const spec = entry.node.relations[name];
      const resources = isEdgeRelation(spec)
        ? groupEntries(spec).map((group) => group.resource)
        : isArrayRelation(spec) && spec.group !== undefined
          ? [spec.group.resource]
          : [];
      for (const resource of resources) {
        if (resource !== entry.node.name) {
          out.add(resource);
        }
      }
    }
  }
  return [...out].toSorted();
}

/**
 * Plan entries by name, each after the group resources its helper calls (SQL
 * function bodies are checked on create).
 */
function dependencyOrder(plan: GraphPlan): readonly GraphResource[] {
  const out: GraphResource[] = [];
  const done = new Set<string>();
  const visit = (name: string): void => {
    const entry = plan.get(name);
    if (entry === undefined || done.has(name)) {
      return;
    }
    done.add(name);
    for (const target of groupTargets(entry)) {
      visit(target);
    }
    out.push(entry);
  };
  for (const name of [...plan.keys()].toSorted()) {
    visit(name);
  }
  return out;
}

export function graphIdsSql(
  ctx: RlsSqlContext,
  plan: GraphPlan,
  tables: Readonly<Record<string, string>> | undefined,
): string {
  return dependencyOrder(plan)
    .filter((entry) => entry.relations.size > 0 || entry.closure !== undefined)
    .map((entry) => permittedSql(ctx, plan, entry, tables))
    .join("\n");
}

/**
 * The graph preamble: `permitted_<resource>_ids` for every resource a graph
 * grant reads, and the closure table with its triggers for every self-parented
 * resource a grant walks. Empty when no grant is a graph grant.
 */
export function graphSql(
  ctx: RlsSqlContext,
  plan: GraphPlan,
  tables: Readonly<Record<string, string>> | undefined,
): string {
  if (plan.size === 0) {
    return "";
  }
  const sqlNames = new Map<string, string>();
  for (const name of plan.keys()) {
    const helper = graphHelper(name);
    const sql = graphSqlName(name) ?? name;
    if (ctx.scopes.some((scope) => scope.name === sql)) {
      throw configError(
        `PermDock CLI: resource '${name}' has graph relations and shares its SQL name with the ${sql} scope, so ${helper} would replace the scope helper; rename the resource (permdock doctor PD032)`,
      );
    }
    const other = sqlNames.get(sql);
    if (other !== undefined) {
      throw configError(
        `PermDock CLI: resources '${other}' and '${name}' both name the SQL helper ${helper}; rename one (permdock doctor PD032)`,
      );
    }
    sqlNames.set(sql, name);
  }
  const entries = dependencyOrder(plan);
  const chunks = entries.flatMap((entry) => [
    ...(entry.relations.size === 0 && entry.closure === undefined
      ? []
      : [permittedSql(ctx, plan, entry, tables)]),
    ...(entry.timed.size === 0
      ? []
      : [permittedAtSql(ctx, plan, entry, tables)]),
    ...[...entry.links]
      .toSorted()
      .map((link) => linkSql(ctx, entry.node, link, tables)),
  ]);
  const walked = entries.filter((entry) => entry.closure !== undefined);
  if (walked.length > 0) {
    chunks.push(closureTableSql(ctx));
    for (const entry of walked) {
      chunks.push(closureObjectsSql(ctx, entry, entry.closure ?? 0, tables));
    }
    for (const entry of walked) {
      const helper = restrictedRowsHelperSql(ctx, plan, entry, tables);
      if (helper !== "") {
        chunks.push(helper);
      }
    }
  }
  return `${chunks.join("\n\n")}\n`;
}
