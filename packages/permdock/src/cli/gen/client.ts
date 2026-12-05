import type {
  Permission,
  PermissionTree,
} from "../../core/permission-types.ts";
import type { GenModel } from "./model.ts";

import { pascalCase } from "./model.ts";

type Entry =
  | { readonly leaf: Permission }
  | { readonly group: readonly (readonly [string, Entry])[] };

function text(value: string): string {
  return JSON.stringify(value);
}

function isLeaf(node: PermissionTree | Permission): node is Permission {
  return "key" in node && "scope" in node && "action" in node;
}

/** The tree as `definePermissions` nests it: groups of groups and leaves. */
function entryOf(node: PermissionTree | Permission): Entry {
  if (isLeaf(node)) {
    return { leaf: node };
  }
  const group: (readonly [string, Entry])[] = [];
  for (const key of Object.keys(node)) {
    const child = node[key];
    if (child !== undefined) {
      group.push([key, entryOf(child)]);
    }
  }
  return { group };
}

function render(
  entry: Entry,
  rows: ReadonlyMap<string, string>,
  used: Set<string>,
  indent: string,
): string {
  if ("leaf" in entry) {
    const { key, resource, action, scope, kind } = entry.leaf;
    const row = rows.get(resource);
    if (row !== undefined) {
      used.add(row);
    }
    return `handle<${text(key)}, ${row ?? "unknown"}, ${text(kind)}>(${[key, resource, action, scope, kind].map(text).join(", ")})`;
  }
  const inner = `${indent}  `;
  const lines = entry.group.map(
    ([name, child]) =>
      `${inner}${JSON.stringify(name)}: ${render(child, rows, used, inner)},`,
  );
  return `Object.freeze({\n${lines.join("\n")}\n${indent}})`;
}

/**
 * `client`: the permission tree as plain handles. A handle is a frozen leaf
 * with `key`, `resource`, `action`, `scope` and `kind`, typed with the row from
 * `types.ts`. The module imports no schema, title, relation or policy, so a
 * client component that reads it ships none of them.
 */
export function clientModule(
  tree: PermissionTree,
  model: GenModel,
  header: string,
): string {
  const rows = new Map(
    model.resources
      .filter((resource) => resource.schema !== undefined)
      .map((resource) => [resource.name, `${pascalCase(resource.name)}Row`]),
  );
  const used = new Set<string>();
  const body = render(entryOf(tree), rows, used, "");
  const imports = [
    `import type { Permission } from "permdock";`,
    ...(used.size === 0
      ? []
      : [
          `import type { ${[...used].toSorted().join(", ")} } from "./types.ts";`,
        ]),
  ];
  return `${[
    header,
    imports.join("\n"),
    [
      `function handle<K extends string, T, Kind extends Permission["kind"]>(`,
      `  key: K,`,
      `  resource: string,`,
      `  action: string,`,
      `  scope: string,`,
      `  kind: Kind,`,
      `): Permission<K, T, Kind> {`,
      `  return Object.freeze({ key, resource, action, scope, kind, meta: Object.freeze({}) });`,
      `}`,
    ].join("\n"),
    [
      `/**`,
      ` * The policy's permissions for client code: each handle carries the key, the`,
      ` * resource, the action, the scope and the kind, and nothing else. Identity is`,
      ` * by key, so a check answers as it does for the leaf from \`definePermissions\`.`,
      ` */`,
      `export const permissions = ${body};`,
    ].join("\n"),
  ].join("\n\n")}\n`;
}
