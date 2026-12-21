import { byCodePoint } from "../core/compare.ts";

export type AnnotatedRoute = {
  readonly method: string;
  readonly path: string;
  readonly permission?: string;
  readonly operationId?: string;
  readonly check?: "kernel" | "handler";
  readonly oauthScopes?: readonly string[];
};

/** Extra exports of a map read from an OpenAPI document. */
export type OperationsModuleExtras = {
  /** Operation labels by group name. */
  readonly groups?: Readonly<Record<string, readonly string[]>>;
  /** The tenant path parameter of each operation that has one, by label. */
  readonly tenants?: Readonly<Record<string, string>>;
};

/** One named `Record<string, OperationEntry>` export in an entries module. */
export type OperationsEntriesExport = {
  readonly name: string;
  readonly routes: readonly AnnotatedRoute[];
  /** `"entry"` writes the declared fields; `"scope"` writes `{}`. */
  readonly shape?: "entry" | "scope";
};

/** Options for `operationsEntriesModule`. */
export type OperationsEntriesModuleOptions = {
  /** Module specifier for `permissions`; defaults to `"./permissions.ts"`. */
  readonly permissionsImport?: string;
};

function permissionExpr(key: string): string {
  const access = key
    .split(".")
    .map((part) =>
      /^[A-Za-z_$][\w$]*$/u.test(part)
        ? `.${part}`
        : `[${JSON.stringify(part)}]`,
    );
  return `permissions${access.join("")}`;
}

function entryOf(route: AnnotatedRoute): string {
  const permission =
    route.permission === undefined
      ? undefined
      : permissionExpr(route.permission);
  const scopes =
    route.oauthScopes === undefined
      ? undefined
      : `[${route.oauthScopes.map((scope) => JSON.stringify(scope)).join(", ")}]`;
  const check =
    route.check === undefined ? undefined : JSON.stringify(route.check);
  if (
    permission !== undefined &&
    scopes === undefined &&
    check === undefined &&
    route.operationId === undefined
  ) {
    return permission;
  }
  const fields = [
    ...(route.operationId === undefined
      ? []
      : [`operationId: ${JSON.stringify(route.operationId)}`]),
    ...(permission === undefined ? [] : [`permission: ${permission}`]),
    ...(scopes === undefined ? [] : [`oauthScopes: ${scopes}`]),
    ...(check === undefined ? [] : [`enforcement: ${check}`]),
  ];
  return `{ ${fields.join(", ")} }`;
}

function entryBlock(route: AnnotatedRoute, shape: "entry" | "scope"): string {
  const label = JSON.stringify(`${route.method} ${route.path}`);
  if (shape === "scope") {
    return `  ${label}: {},`;
  }
  const fields = [
    ...(route.check === undefined
      ? []
      : [`    enforcement: ${JSON.stringify(route.check)},`]),
    ...(route.oauthScopes === undefined || route.oauthScopes.length === 0
      ? []
      : [
          `    oauthScopes: [${route.oauthScopes.map((scope) => JSON.stringify(scope)).join(", ")}],`,
        ]),
    ...(route.operationId === undefined
      ? []
      : [`    operationId: ${JSON.stringify(route.operationId)},`]),
    ...(route.permission === undefined
      ? []
      : [`    permission: ${permissionExpr(route.permission)},`]),
  ];
  if (fields.length === 0) {
    return `  ${label}: {},`;
  }
  return [`  ${label}: {`, ...fields, "  },"].join("\n");
}

function exportRecord(
  name: string,
  value: Readonly<Record<string, unknown>>,
): string {
  return Object.keys(value).length === 0
    ? ""
    : `\nexport const ${name} = ${JSON.stringify(value, undefined, 2)} as const;\n`;
}

/** A module exporting `operations` from the annotated routes. */
export function operationsModule(
  routes: readonly AnnotatedRoute[],
  extras: OperationsModuleExtras = {},
): string {
  const lines = routes.map(
    (route) =>
      `  ${JSON.stringify(`${route.method} ${route.path}`)}: ${entryOf(route)},`,
  );
  return `import { operationPermissions } from "permdock/openapi";
import { permissions } from "./permissions.ts";

export const operations = operationPermissions({
${lines.join("\n")}
});
${exportRecord("operationGroups", extras.groups ?? {})}${exportRecord("operationTenants", extras.tenants ?? {})}`;
}

/** A module exporting named `Record<string, OperationEntry>` records. */
export function operationsEntriesModule(
  records: readonly OperationsEntriesExport[],
  options: OperationsEntriesModuleOptions = {},
): string {
  const needsPermissions = records.some(
    (record) =>
      (record.shape ?? "entry") !== "scope" &&
      record.routes.some((route) => route.permission !== undefined),
  );
  const permissionsImport = options.permissionsImport ?? "./permissions.ts";
  const blocks = records.map((record) => {
    const shape = record.shape ?? "entry";
    const sorted = [...record.routes].toSorted((left, right) =>
      byCodePoint(
        `${left.method} ${left.path}`,
        `${right.method} ${right.path}`,
      ),
    );
    if (sorted.length === 0) {
      return `export const ${record.name} = {} satisfies Record<string, OperationEntry>;`;
    }
    return [
      `export const ${record.name} = {`,
      ...sorted.map((route) => entryBlock(route, shape)),
      "} satisfies Record<string, OperationEntry>;",
    ].join("\n");
  });
  return [
    "// @generated by permdock openapi annotate; do not edit",
    "",
    'import type { OperationEntry } from "permdock/openapi";',
    ...(needsPermissions
      ? [
          "",
          `import { permissions } from ${JSON.stringify(permissionsImport)};`,
        ]
      : []),
    ...blocks.flatMap((block) => ["", block]),
    "",
  ].join("\n");
}
