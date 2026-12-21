import { isRecord } from "../../core/compact.ts";

/** A policy name a migration changes: one policy, or every name a rule matches. */
export type PolicyRename =
  | {
      readonly kind: "one";
      readonly schema: string;
      readonly table: string;
      readonly from: string;
      readonly to: string;
    }
  | {
      readonly kind: "rule";
      readonly names: Readonly<Record<string, true>>;
      readonly prefixes: readonly string[];
      /** The new name: `prefix` and the old name from character `from` on. */
      readonly prefix: string;
      readonly from: number;
    };

const IDENT = String.raw`("[^"]+"|[A-Za-z_][\w$]*)`;
const QUALIFIED = String.raw`((?:"[^"]+"|[A-Za-z_][\w$]*)(?:\.(?:"[^"]+"|[A-Za-z_][\w$]*))?)`;

function unquote(name: string): string {
  return name.startsWith('"')
    ? name.slice(1, -1).replaceAll('""', '"')
    : name.toLowerCase();
}

function tableOf(name: string): {
  readonly schema: string;
  readonly table: string;
} {
  const parts = [...name.matchAll(/"[^"]+"|[^.]+/gu)].map((part) =>
    unquote(part[0]),
  );
  const table = parts.at(-1) ?? "";
  return {
    schema: parts.length > 1 ? (parts[0] ?? "public") : "public",
    table,
  };
}

/** `alter policy <name> on <table> rename to <name>` as a statement. */
export function renamedPolicy(
  node: Readonly<Record<string, unknown>>,
): PolicyRename | undefined {
  const relation = node["relation"];
  if (
    node["renameType"] !== "OBJECT_POLICY" ||
    !isRecord(relation) ||
    typeof relation["relname"] !== "string" ||
    typeof node["subname"] !== "string" ||
    typeof node["newname"] !== "string"
  ) {
    return undefined;
  }
  return {
    kind: "one",
    schema:
      typeof relation["schemaname"] === "string"
        ? relation["schemaname"]
        : "public",
    table: relation["relname"],
    from: node["subname"],
    to: node["newname"],
  };
}

function arrays(body: string): ReadonlyMap<string, readonly string[]> {
  const found = new Map<string, readonly string[]>();
  for (const match of body.matchAll(
    /(\w+)\s+(?:constant\s+)?text\[\]\s*:=\s*array\[([^\]]*)\]/giu,
  )) {
    const name = match[1];
    const items = [...(match[2] ?? "").matchAll(/'((?:[^']|'')*)'/gu)].map(
      (item) => (item[1] ?? "").replaceAll("''", "'"),
    );
    if (name !== undefined) {
      found.set(name.toLowerCase(), items);
    }
  }
  return found;
}

/**
 * The policy renames in the body of a `do` block: plain `alter policy ...
 * rename to` statements, and the loop better-supabase writes that renames every
 * policy whose name is in one text array or starts with an entry of another, as
 * `execute format('alter policy %I on %s rename to %I', r.name, r.rel,
 * '<prefix>' || substr(r.name, <n>))`.
 */
export function doBlockRenames(body: string): readonly PolicyRename[] {
  const renames: PolicyRename[] = [];
  const plain = new RegExp(
    String.raw`alter\s+policy\s+${IDENT}\s+on\s+${QUALIFIED}\s+rename\s+to\s+${IDENT}`,
    "giu",
  );
  for (const match of body.matchAll(plain)) {
    const [, from, table, to] = match;
    if (from !== undefined && table !== undefined && to !== undefined) {
      renames.push({
        kind: "one",
        ...tableOf(table),
        from: unquote(from),
        to: unquote(to),
      });
    }
  }
  const dynamic =
    /alter\s+policy\s+%I\s+on\s+%s\s+rename\s+to\s+%I'\s*,\s*(\w+)\.(\w+)\s*,\s*\w+\.\w+\s*,\s*'([^']*)'\s*\|\|\s*substr\(\s*\1\.\2\s*,\s*(\d+)\s*\)/giu;
  const lists = arrays(body);
  for (const match of body.matchAll(dynamic)) {
    const prefix = match[3];
    const from = Number(match[4]);
    if (prefix === undefined || !Number.isInteger(from)) {
      continue;
    }
    // SQL facts cross a JSON boundary, and a policy name can be any identifier.
    const names: Record<string, true> = Object.create(null);
    const prefixes: string[] = [];
    for (const [name, items] of lists) {
      if (new RegExp(String.raw`unnest\(\s*${name}\s*\)`, "iu").test(body)) {
        prefixes.push(...items);
      } else if (
        new RegExp(String.raw`=\s*any\s*\(\s*${name}\s*\)`, "iu").test(body)
      ) {
        for (const item of items) {
          names[item] = true;
        }
      }
    }
    renames.push({ kind: "rule", names, prefixes, prefix, from });
  }
  return renames;
}

/** The body of a `do` statement, from its `as` argument. */
export function doBody(node: Readonly<Record<string, unknown>>): string {
  const args = node["args"];
  for (const arg of Array.isArray(args) ? args : []) {
    const elem: unknown = isRecord(arg) ? arg["DefElem"] : undefined;
    const value: unknown = isRecord(elem) ? elem["arg"] : undefined;
    const string: unknown = isRecord(value) ? value["String"] : undefined;
    if (
      isRecord(elem) &&
      elem["defname"] === "as" &&
      isRecord(string) &&
      typeof string["sval"] === "string"
    ) {
      return string["sval"];
    }
  }
  return "";
}

/**
 * The name `rename` gives a policy named `name` on `schema.table`, or
 * `undefined` when it leaves the policy alone.
 */
export function renamedName(
  rename: PolicyRename,
  schema: string,
  table: string,
  name: string,
): string | undefined {
  if (rename.kind === "one") {
    return rename.schema.toLowerCase() === schema.toLowerCase() &&
      rename.table.toLowerCase() === table.toLowerCase() &&
      rename.from === name
      ? rename.to
      : undefined;
  }
  return Object.hasOwn(rename.names, name) ||
    rename.prefixes.some((prefix) => name.startsWith(prefix))
    ? `${rename.prefix}${name.slice(rename.from - 1)}`
    : undefined;
}
