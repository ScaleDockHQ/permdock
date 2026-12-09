import type { Scope } from "../../core/scopes.ts";
import type {
  RlsTable,
  RlsTableOwner,
  RlsTableVia,
  RlsTableViaInput,
} from "../types.ts";

import { configError } from "../core/errors.ts";
import { permittedIdsHelper } from "./names.ts";

/**
 * The `schema.table` an `rls.tables` entry names, or `resource` when it names
 * none or is `false`.
 */
export function tableNameOf(
  entry: RlsTable | undefined,
  resource: string,
  tables?: Readonly<Record<string, RlsTable>>,
): string {
  if (entry === undefined || entry === false) {
    return resource;
  }
  if (typeof entry === "string") {
    return entry;
  }
  if ("tableOf" in entry) {
    const owner = tables?.[entry.tableOf];
    return typeof owner === "object" && "tableOf" in owner
      ? entry.tableOf
      : tableNameOf(owner, entry.tableOf);
  }
  return entry.table ?? resource;
}

/**
 * `rls.tables` as resource to table name, the `via` objects reduced to their
 * `table` and the `false` entries left out.
 */
export function tableNames(
  tables: Readonly<Record<string, RlsTable>> | undefined,
): Readonly<Record<string, string>> | undefined {
  return tables === undefined
    ? undefined
    : Object.fromEntries(
        Object.entries(tables)
          .filter(([, entry]) => entry !== false)
          .map(([resource, entry]) => [
            resource,
            tableNameOf(entry, resource, tables),
          ]),
      );
}

function isOwner(entry: RlsTable): entry is RlsTableOwner {
  return typeof entry === "object" && !("tableOf" in entry);
}

/**
 * The resources `rls.tables` marks `false` or `{ tableOf }`, plus every
 * resource an owner's `also` names: no policies of their own, their grants only
 * seeded.
 */
export function tablelessResources(
  tables: Readonly<Record<string, RlsTable>> | undefined,
): ReadonlySet<string> {
  const out = new Set<string>();
  for (const [resource, entry] of Object.entries(tables ?? {})) {
    if (entry === false || (typeof entry === "object" && "tableOf" in entry)) {
      out.add(resource);
    }
    if (isOwner(entry)) {
      for (const name of entry.also ?? []) {
        out.add(name);
      }
    }
  }
  return out;
}

/**
 * Rejects a `{ tableOf }` entry that names its own resource, a `false` entry or
 * another `{ tableOf }` entry: the owner must have a table of its own.
 */
export function checkSharedTables(
  tables: Readonly<Record<string, RlsTable>> | undefined,
): void {
  for (const [resource, entry] of Object.entries(tables ?? {})) {
    if (typeof entry === "string" || entry === false || !("tableOf" in entry)) {
      continue;
    }
    const owner = tables?.[entry.tableOf];
    if (
      entry.tableOf === resource ||
      owner === false ||
      (typeof owner === "object" && "tableOf" in owner)
    ) {
      throw configError(
        `PermDock CLI: rls.tables.${resource}.tableOf names ${entry.tableOf}, which must be another resource with a table of its own`,
      );
    }
  }
}

/** The most parents a `via` list may reach through. */
const MAX_VIA_HOPS = 4;

/** One parent of a `via` chain, with its defaults filled in. */
export type ResolvedHop = {
  /** `permitted_<parent, singular>_ids`. */
  readonly helper: string;
  /** `schema.table` of the parent. */
  readonly table: string;
  /** The parent's column: the next hop's id, or the scope instance id. */
  readonly column: string;
  readonly id: string;
  readonly type: string;
  /** What `column` holds: the next hop's helper, or the scope's instance ids. */
  readonly next:
    | { readonly kind: "hop"; readonly helper: string }
    | { readonly kind: "scope"; readonly scope: string };
};

/**
 * An `rls.tables` `via` entry with its defaults filled in. The flat fields
 * describe the first hop (the parent the table's `key` column points at);
 * `hops` lists the whole chain, nearest first, and `scope` is the one the last
 * hop reaches.
 */
export type ResolvedVia = {
  /** `permitted_<parent, singular>_ids` of the first hop. */
  readonly helper: string;
  /** This table's column holding the first parent's id. */
  readonly key: string;
  /** The scope the last hop's `column` holds. */
  readonly scope: string;
  /** `schema.table` of the first parent. */
  readonly table: string;
  readonly column: string;
  readonly id: string;
  readonly type: string;
  readonly hops: readonly ResolvedHop[];
};

function singular(name: string): string {
  if (name.endsWith("ies")) {
    return `${name.slice(0, -3)}y`;
  }
  if (name.endsWith("sses")) {
    return name.slice(0, -2);
  }
  return name.endsWith("s") && !name.endsWith("ss") ? name.slice(0, -1) : name;
}

/** The hops of a `via` entry: a lone object is one hop. */
export function viaList(via: RlsTableViaInput): readonly RlsTableVia[] {
  return isHopList(via) ? via : [via];
}

function isHopList(via: RlsTableViaInput): via is readonly RlsTableVia[] {
  return Array.isArray(via);
}

function sameHop(a: ResolvedHop, b: ResolvedHop): boolean {
  return (
    a.table === b.table &&
    a.column === b.column &&
    a.id === b.id &&
    a.type === b.type &&
    a.next.kind === b.next.kind &&
    (a.next.kind === "hop"
      ? a.next.helper === (b.next.kind === "hop" ? b.next.helper : undefined)
      : a.next.scope === (b.next.kind === "scope" ? b.next.scope : undefined))
  );
}

/** The `via` entries of `rls.tables`, by resource. */
export function resolveVias(
  tables: Readonly<Record<string, RlsTable>> | undefined,
  scopes: readonly Scope[],
  dialect: string,
): Readonly<Record<string, ResolvedVia>> | undefined {
  const out: Record<string, ResolvedVia> = {};
  for (const [resource, entry] of Object.entries(tables ?? {})) {
    if (!isOwner(entry) || entry.via === undefined) {
      continue;
    }
    const list = viaList(entry.via);
    const label = `rls.tables.${resource}.via`;
    if (list.length === 0 || list.length > MAX_VIA_HOPS) {
      throw configError(
        `PermDock CLI: ${label} lists ${list.length} hops; give one to ${MAX_VIA_HOPS}`,
      );
    }
    const first = list[0];
    const last = list.at(-1);
    if (first === undefined || last === undefined) {
      continue;
    }
    for (const [index, hop] of list.entries()) {
      if (index > 0 && hop.key !== undefined) {
        throw configError(
          `PermDock CLI: ${label}[${index}].key is set; only the first hop has a key, because the next hop is reached through the previous hop's column`,
        );
      }
      if (index < list.length - 1 && hop.scope !== undefined) {
        throw configError(
          `PermDock CLI: ${label}[${index}].scope is set; only the last hop names the scope its column holds`,
        );
      }
    }
    const scope = last.scope ?? scopes[0]?.name;
    if (scope === undefined || !scopes.some((item) => item.name === scope)) {
      throw configError(
        `PermDock CLI: ${label}.scope '${scope ?? ""}' is not a scope of the policy (${scopes.map((item) => item.name).join(", ")})`,
      );
    }
    const names = list.map((hop) =>
      singular(hop.table.slice(hop.table.lastIndexOf(".") + 1)),
    );
    const qualifiedTables = list.map((hop) =>
      hop.table.includes(".") ? hop.table : `public.${hop.table}`,
    );
    if (new Set(qualifiedTables).size !== qualifiedTables.length) {
      throw configError(
        `PermDock CLI: ${label} passes through the same table twice; a chain visits each parent once`,
      );
    }
    const hops = list.map((hop, index): ResolvedHop => {
      const nextName = names[index + 1];
      return {
        helper: permittedIdsHelper(names[index] ?? ""),
        table: qualifiedTables[index] ?? hop.table,
        column: hop.column,
        id: hop.id ?? "id",
        type: hop.type ?? (dialect === "supabase" ? "uuid" : "text"),
        next:
          nextName === undefined
            ? { kind: "scope", scope }
            : { kind: "hop", helper: permittedIdsHelper(nextName) },
      };
    });
    const head = hops[0];
    if (head === undefined) {
      continue;
    }
    out[resource] = {
      helper: head.helper,
      key: first.key ?? `${names[0] ?? ""}_id`,
      scope,
      table: head.table,
      column: head.column,
      id: head.id,
      type: head.type,
      hops,
    };
  }
  const helpers = new Map<string, ResolvedHop>();
  for (const [resource, via] of Object.entries(out)) {
    for (const hop of via.hops) {
      const seen = helpers.get(hop.helper);
      if (seen !== undefined && !sameHop(seen, hop)) {
        throw configError(
          `PermDock CLI: rls.tables.${resource}.via names ${hop.helper}, which another resource defines over a different parent or a different next hop; give the parents different table names`,
        );
      }
      helpers.set(hop.helper, hop);
    }
  }
  return Object.keys(out).length === 0 ? undefined : out;
}
