import { existsSync, globSync, readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { parse } from "yaml";

import type { PermissionTree } from "../../core/permission-types.ts";
import type {
  AnnotatedRoute,
  OperationsEntriesExport,
  OperationsModuleExtras,
} from "../../openapi/annotate-routes.ts";
import type {
  OpenApiOperationRef,
  OperationDeclaration,
  OperationSkipCause,
} from "../../openapi/operations.ts";
import type { CommandResult, Finding } from "../core/result.ts";
import type {
  CliIo,
  OpenApiAnnotateConfig,
  OpenApiAnnotateOperation,
  PermDockConfig,
} from "../types.ts";
import type { RouteHandlerExport } from "./route-handlers.ts";

import { isRecord } from "../../core/compact.ts";
import { byCodePoint } from "../../core/compare.ts";
import {
  operationsEntriesModule,
  operationsModule,
} from "../../openapi/annotate-routes.ts";
import {
  HTTP_METHODS,
  operationPermissionsFromOpenApi,
} from "../../openapi/operations.ts";
import { CliError, configError, describeError } from "../core/errors.ts";
import { applyFiles, planFiles } from "../core/files.ts";
import { asPermissionTree, loadModule, pickNamed } from "../project/load.ts";
import { routeHandlersFromSource } from "./route-handlers.ts";

const DOCS = "https://permdock.com/docs/cli/openapi";
const PARAMETER = /^[A-Za-z_][A-Za-z0-9_-]*$/u;
const IDENTIFIER = /^[A-Za-z_$][\w$]*$/u;

type DocOperation = {
  readonly label: string;
  readonly method: string;
  readonly path: string;
  readonly node: Record<string, unknown>;
};

type ValidatedAnnotate = {
  readonly output: "module" | "entries";
  readonly onNoPermission: "error" | "skip";
  readonly requireOperationId: boolean;
  readonly handlerEnforcementScope: "any" | "tenant";
  readonly routes: readonly string[];
  readonly routesBase: string | undefined;
  readonly exports: Readonly<
    Record<
      string,
      {
        readonly select: (operation: OpenApiAnnotateOperation) => boolean;
        readonly shape: "entry" | "scope";
      }
    >
  >;
  readonly permissionsImport: string | undefined;
};

function validateAnnotateConfig(
  annotate: OpenApiAnnotateConfig | undefined,
): ValidatedAnnotate {
  if (annotate === undefined) {
    return {
      output: "module",
      onNoPermission: "error",
      requireOperationId: false,
      handlerEnforcementScope: "any",
      routes: [],
      routesBase: undefined,
      exports: {},
      permissionsImport: undefined,
    };
  }
  const output: unknown = annotate.output ?? "module";
  if (output !== "module" && output !== "entries") {
    throw configError(
      `PermDock CLI: openapi.annotate.output must be 'module' or 'entries', got '${String(output)}'`,
    );
  }
  const onNoPermission: unknown = annotate.onNoPermission ?? "error";
  if (onNoPermission !== "error" && onNoPermission !== "skip") {
    throw configError(
      `PermDock CLI: openapi.annotate.onNoPermission must be 'error' or 'skip', got '${String(onNoPermission)}'`,
    );
  }
  const requireOperationId: unknown = annotate.requireOperationId ?? false;
  if (typeof requireOperationId !== "boolean") {
    throw configError(
      "PermDock CLI: openapi.annotate.requireOperationId must be a boolean",
    );
  }
  const handlerEnforcementScope: unknown =
    annotate.handlerEnforcementScope ?? "any";
  if (
    handlerEnforcementScope !== "any" &&
    handlerEnforcementScope !== "tenant"
  ) {
    throw configError(
      `PermDock CLI: openapi.annotate.handlerEnforcementScope must be 'any' or 'tenant', got '${String(handlerEnforcementScope)}'`,
    );
  }
  const routes: unknown = annotate.routes ?? [];
  if (
    !Array.isArray(routes) ||
    !routes.every((item) => typeof item === "string" && item !== "")
  ) {
    throw configError(
      "PermDock CLI: openapi.annotate.routes must be an array of non-empty glob strings",
    );
  }
  const routesBase: unknown = annotate.routesBase;
  if (routesBase !== undefined && typeof routesBase !== "string") {
    throw configError(
      "PermDock CLI: openapi.annotate.routesBase must be a string",
    );
  }
  const permissionsImport: unknown = annotate.permissionsImport;
  if (
    permissionsImport !== undefined &&
    (typeof permissionsImport !== "string" || permissionsImport === "")
  ) {
    throw configError(
      "PermDock CLI: openapi.annotate.permissionsImport must be a non-empty string",
    );
  }
  const rawExports: unknown = annotate.exports ?? {};
  if (!isRecord(rawExports)) {
    throw configError(
      "PermDock CLI: openapi.annotate.exports must be an object of named export configs",
    );
  }
  const validatedExports: Record<
    string,
    {
      readonly select: (operation: OpenApiAnnotateOperation) => boolean;
      readonly shape: "entry" | "scope";
    }
  > = {};
  for (const [name, entry] of Object.entries(rawExports)) {
    if (!IDENTIFIER.test(name)) {
      throw configError(
        `PermDock CLI: openapi.annotate.exports key '${name}' must be a valid JavaScript identifier`,
      );
    }
    if (!isRecord(entry) || typeof entry["select"] !== "function") {
      throw configError(
        `PermDock CLI: openapi.annotate.exports.${name} must be an object with a select function`,
      );
    }
    const shape: unknown = entry["shape"] ?? "entry";
    if (shape !== "entry" && shape !== "scope") {
      throw configError(
        `PermDock CLI: openapi.annotate.exports.${name}.shape must be 'entry' or 'scope', got '${String(shape)}'`,
      );
    }
    // SAFETY: validated above that `entry["select"]` is a function and `shape` is `"entry" | "scope"`.
    const select = entry["select"] as (
      operation: OpenApiAnnotateOperation,
    ) => boolean;
    validatedExports[name] = { select, shape };
  }
  if (output === "entries" && Object.keys(validatedExports).length === 0) {
    throw configError(
      "PermDock CLI: openapi.annotate.exports must declare at least one export when output is 'entries'",
    );
  }
  return {
    output,
    onNoPermission,
    requireOperationId,
    handlerEnforcementScope,
    routes,
    routesBase,
    exports: validatedExports,
    permissionsImport,
  };
}

function skipFinding(
  operation: OpenApiOperationRef,
  cause: OperationSkipCause,
  node: Record<string, unknown>,
  onNoPermission: "error" | "skip",
): Finding | undefined {
  const keys = declaredKeys(node);
  const label = `${operation.method} ${operation.path}`;
  const base = { severity: "error", docs: DOCS } as const;
  switch (cause) {
    case "public":
    case "handler":
      return undefined;
    case "no-permission":
      if (onNoPermission === "skip") {
        return undefined;
      }
      return {
        ...base,
        code: "operation-no-permission",
        message: `${label} names no permission`,
        fix: "Add x-permdock-permissions to the operation, or security: [] when it is public",
      };
    case "several-permissions":
      return {
        ...base,
        code: "operation-several-permissions",
        message: `${label} names several permissions (${keys}); an operation maps to one`,
        fix: "Keep one key, or split the operation",
      };
    case "unknown-permission":
      return {
        ...base,
        code: "operation-unknown-permission",
        message: `${label} names '${keys}', which the permission vocabulary does not declare`,
        fix: "Use a key from the permissions module, or add the permission",
      };
    case "invalid-extension":
      if (Object.hasOwn(node, "x-authorization")) {
        return {
          ...base,
          code: "operation-removed-extension",
          message: `${label} uses x-authorization, which was removed in 0.41; the operation is left out`,
          fix: "Replace it with x-permdock-permissions: [<key>], plus x-permdock-enforcement: handler where it said check: handler or was the string handler",
        };
      }
      if (Object.hasOwn(node, "x-oauth-scopes")) {
        return {
          ...base,
          code: "operation-removed-extension",
          message: `${label} uses x-oauth-scopes, which was removed in 0.41; the operation is left out`,
          fix: "Rename it to x-permdock-oauthScopes",
        };
      }
      return {
        ...base,
        code: "operation-invalid-extension",
        message: `${label} has a malformed x-permdock-permissions, x-permdock-enforcement or x-permdock-oauthScopes value`,
      };
    default: {
      const never: never = cause;
      return never;
    }
  }
}

function declaredKeys(node: Record<string, unknown>): string {
  const raw = node["x-permdock-permissions"];
  const list = Array.isArray(raw) ? raw : [raw];
  return list.filter((key) => typeof key === "string").join(", ");
}

function operationsOf(document: Record<string, unknown>): DocOperation[] {
  const paths = isRecord(document["paths"]) ? document["paths"] : {};
  const out: DocOperation[] = [];
  for (const [path, item] of Object.entries(paths)) {
    if (!isRecord(item)) {
      continue;
    }
    for (const [method, node] of Object.entries(item)) {
      if (HTTP_METHODS.has(method.toUpperCase()) && isRecord(node)) {
        const upper = method.toUpperCase();
        out.push({ label: `${upper} ${path}`, method: upper, path, node });
      }
    }
  }
  return out;
}

/** The first tag, else the first static path segment, else `root`. */
function groupOf(operation: DocOperation): string {
  const tags = operation.node["tags"];
  const tag = Array.isArray(tags)
    ? tags.find((item) => typeof item === "string" && item !== "")
    : undefined;
  if (typeof tag === "string") {
    return tag;
  }
  const segment = operation.path
    .split("/")
    .find((part) => part !== "" && !part.startsWith("{"));
  return segment ?? "root";
}

function tenantParameter(path: string, name: string): string | undefined {
  return path.split("/").includes(`{${name}}`) ? name : undefined;
}

function matchesTenantPaths(
  path: string,
  tenantPaths: readonly string[],
): boolean {
  for (const prefix of tenantPaths) {
    const normalized = prefix.length > 1 ? prefix.replace(/\/+$/u, "") : prefix;
    if (
      normalized === "/" ||
      path === normalized ||
      path.startsWith(`${normalized}/`)
    ) {
      return true;
    }
  }
  return false;
}

function relativeImport(outFile: string, targetFile: string): string {
  const relPath = relative(dirname(outFile), targetFile).replaceAll("\\", "/");
  return relPath.startsWith(".") ? relPath : `./${relPath}`;
}

async function loadTree(
  cwd: string,
  config: PermDockConfig,
  permissions: string | undefined,
): Promise<{ readonly tree: PermissionTree; readonly modulePath: string }> {
  const module = permissions ?? config.permissions;
  if (module === undefined) {
    throw new CliError(
      "action",
      "openapi annotate --doc needs --permissions, or permissions in the config, to validate keys against",
      { code: "input_required", extensions: { missing: ["--permissions"] } },
    );
  }
  const resolved = resolve(cwd, module);
  return {
    tree: asPermissionTree(
      pickNamed(await loadModule(resolved), ["permissions"]),
    ),
    modulePath: resolved,
  };
}

function readDocument(cwd: string, doc: string): Record<string, unknown> {
  const path = resolve(cwd, doc);
  if (!existsSync(path)) {
    throw configError(`PermDock CLI: document not found: ${doc}`);
  }
  let value: unknown;
  try {
    // JSON is YAML 1.2, so one parser reads both.
    value = parse(readFileSync(path, "utf8"), { maxAliasCount: 50 });
  } catch {
    value = undefined;
  }
  if (!isRecord(value) || !isRecord(value["paths"])) {
    throw configError(
      "PermDock CLI: --doc must be a JSON or YAML OpenAPI document with paths",
    );
  }
  return value;
}

function idFindings(
  operations: readonly DocOperation[],
  requireOperationId: boolean,
): Finding[] {
  const findings: Finding[] = [];
  const seen = new Map<string, string>();
  for (const operation of operations) {
    const id = operation.node["operationId"];
    if (typeof id !== "string" || id === "") {
      const hasPermission =
        operation.node["x-permdock-permissions"] !== undefined;
      findings.push({
        code: "operation-id-missing",
        severity: requireOperationId && hasPermission ? "error" : "warning",
        message: `${operation.label} has no operationId, so a tool or RPC name cannot resolve to it`,
        fix: "Add an operationId",
        docs: DOCS,
      });
      continue;
    }
    const first = seen.get(id);
    if (first === undefined) {
      seen.set(id, operation.label);
    } else {
      findings.push({
        code: "operation-id-duplicate",
        severity: "error",
        message: `${operation.label} repeats operationId '${id}' of ${first}`,
        fix: "Make each operationId unique",
        docs: DOCS,
      });
    }
  }
  return findings;
}

function scanRouteInventory(
  cwd: string,
  patterns: readonly string[],
  routesBase: string | undefined,
  findings: Finding[],
): ReadonlyMap<string, RouteHandlerExport> {
  const discovered = new Map<string, RouteHandlerExport>();
  if (patterns.length === 0) {
    return discovered;
  }
  const files = [
    ...new Set(patterns.flatMap((pattern) => globSync(pattern, { cwd }))),
  ].toSorted(byCodePoint);
  for (const file of files) {
    const source = readFileSync(resolve(cwd, file), "utf8");
    const result = routeHandlersFromSource(
      file,
      source,
      routesBase === undefined ? {} : { base: routesBase },
    );
    if (!result.ok) {
      findings.push({
        code: "route-parse-error",
        severity: "error",
        message: `${file.replaceAll("\\", "/")}: ${result.errors.join("; ")}`,
        fix: "Fix the syntax error in the route module",
        docs: DOCS,
      });
      continue;
    }
    for (const handler of result.handlers) {
      const label = `${handler.method} ${handler.path}`;
      const existing = discovered.get(label);
      if (existing !== undefined) {
        findings.push({
          code: "route-duplicate",
          severity: "error",
          message: `${label} is exported by both ${existing.file} and ${handler.file}`,
          fix: "Remove the duplicate HTTP method handler",
          docs: DOCS,
        });
        continue;
      }
      discovered.set(label, handler);
    }
  }
  return discovered;
}

function checkRouteDocConflicts(input: {
  readonly byLabel: ReadonlyMap<string, DocOperation>;
  readonly entriesByLabel: ReadonlyMap<string, OperationDeclaration>;
  readonly routesByLabel: ReadonlyMap<string, RouteHandlerExport>;
  readonly erroredLabels: ReadonlySet<string>;
  readonly findings: Finding[];
}): void {
  for (const [label, handler] of input.routesByLabel) {
    if (input.erroredLabels.has(label)) {
      continue;
    }
    const docOp = input.byLabel.get(label);
    if (docOp === undefined) {
      continue;
    }
    const entry = input.entriesByLabel.get(label);
    const docPermission = entry?.permission?.key;
    if (
      handler.permission !== undefined &&
      docPermission !== handler.permission
    ) {
      input.findings.push({
        code: "operation-declaration-conflict",
        severity: "error",
        message: `${label} declares @permission '${handler.permission}' in ${handler.file}, but the OpenAPI document declares ${docPermission === undefined ? "none" : `'${docPermission}'`}`,
        fix: "Align the route comment and the OpenAPI document",
        docs: DOCS,
      });
    }
    const rawDocEnforcement = docOp.node["x-permdock-enforcement"];
    const docEnforcement: "kernel" | "handler" =
      entry?.enforcement ??
      (rawDocEnforcement === "handler" ? "handler" : "kernel");
    if (handler.check !== undefined && docEnforcement !== handler.check) {
      input.findings.push({
        code: "operation-declaration-conflict",
        severity: "error",
        message: `${label} declares @permissionCheck '${handler.check}' in ${handler.file}, but the OpenAPI document declares '${docEnforcement}'`,
        fix: "Align the route comment and the OpenAPI document",
        docs: DOCS,
      });
    }
    if (handler.oauthScopes !== undefined) {
      const docScopes = entry?.oauthScopes ?? [];
      const same =
        docScopes.length === handler.oauthScopes.length &&
        docScopes.every(
          (scope, index) => scope === handler.oauthScopes?.[index],
        );
      if (!same) {
        input.findings.push({
          code: "operation-declaration-conflict",
          severity: "error",
          message: `${label} declares @oauthScopes [${handler.oauthScopes.join(", ")}] in ${handler.file}, but the OpenAPI document declares [${docScopes.join(", ")}]`,
          fix: "Align the route comment and the OpenAPI document",
          docs: DOCS,
        });
      }
    }
  }
}

function render(findings: readonly Finding[]): string {
  return findings
    .map(
      (finding) =>
        `${finding.severity}  ${finding.code}  ${finding.message}${finding.fix === undefined ? "" : ` (${finding.fix})`}`,
    )
    .join("\n");
}

function buildUnifiedOperations(input: {
  readonly byLabel: ReadonlyMap<string, DocOperation>;
  readonly entriesByLabel: ReadonlyMap<string, OperationDeclaration>;
  readonly routesByLabel: ReadonlyMap<string, RouteHandlerExport>;
  readonly isTenant: (path: string) => boolean;
}): readonly OpenApiAnnotateOperation[] {
  const labels = [
    ...new Set([
      ...input.byLabel.keys(),
      ...input.entriesByLabel.keys(),
      ...input.routesByLabel.keys(),
    ]),
  ].toSorted(byCodePoint);
  return labels.map((label) => {
    const docOp = input.byLabel.get(label);
    const entry = input.entriesByLabel.get(label);
    const handler = input.routesByLabel.get(label);
    const space = label.indexOf(" ");
    const method =
      entry?.method ??
      docOp?.method ??
      handler?.method ??
      label.slice(0, space);
    const path =
      entry?.path ?? docOp?.path ?? handler?.path ?? label.slice(space + 1);
    const docOperationId = docOp?.node["operationId"];
    const operationId =
      entry?.operationId ??
      (typeof docOperationId === "string" && docOperationId !== ""
        ? docOperationId
        : undefined);
    const rawDocEnforcement = docOp?.node["x-permdock-enforcement"];
    const enforcement: "kernel" | "handler" =
      entry?.enforcement ??
      (rawDocEnforcement === "handler" ? "handler" : "kernel");
    return {
      key: label,
      method,
      path,
      ...(operationId === undefined ? {} : { operationId }),
      ...(entry?.permission === undefined
        ? {}
        : { permission: entry.permission.key }),
      ...(entry?.oauthScopes === undefined
        ? {}
        : { oauthScopes: entry.oauthScopes }),
      enforcement,
      tenant: input.isTenant(path),
      inDocument: docOp !== undefined,
      ...(handler === undefined
        ? {}
        : {
            route: {
              file: handler.file,
              source: handler.source,
              declarationSource: handler.declarationSource,
              ...(handler.permission === undefined
                ? {}
                : { permission: handler.permission }),
              ...(handler.check === undefined ? {} : { check: handler.check }),
              ...(handler.oauthScopes === undefined
                ? {}
                : { oauthScopes: handler.oauthScopes }),
            },
          }),
    };
  });
}

function selectEntriesExports(input: {
  readonly operations: readonly OpenApiAnnotateOperation[];
  readonly exportsConfig: ValidatedAnnotate["exports"];
  readonly findings: Finding[];
}): readonly OperationsEntriesExport[] {
  const rendered: OperationsEntriesExport[] = [];
  for (const [name, spec] of Object.entries(input.exportsConfig)) {
    const selected: AnnotatedRoute[] = [];
    for (const op of input.operations) {
      let include = false;
      try {
        include = spec.select(op);
      } catch (error) {
        input.findings.push({
          code: "operation-select-error",
          severity: "error",
          message: `openapi.annotate.exports.${name}.select threw for ${op.key}: ${describeError(error)}`,
          fix: "Fix the select predicate in permdock.config.ts",
          docs: DOCS,
        });
        break;
      }
      if (!include) {
        continue;
      }
      if (spec.shape === "scope") {
        selected.push({ method: op.method, path: op.path });
      } else {
        selected.push({
          method: op.method,
          path: op.path,
          ...(op.permission === undefined ? {} : { permission: op.permission }),
          ...(op.operationId === undefined
            ? {}
            : { operationId: op.operationId }),
          ...(op.oauthScopes === undefined
            ? {}
            : { oauthScopes: op.oauthScopes }),
          ...(op.enforcement === "handler" ? { check: "handler" } : {}),
        });
      }
    }
    rendered.push({ name, routes: selected, shape: spec.shape });
  }
  return rendered;
}

/**
 * Writes the operations map of an OpenAPI document: each operation's
 * permission, `operationId`, scopes and enforcement, the operations by group,
 * and the tenant path parameter each one carries — or named `OperationEntry`
 * records when `openapi.annotate.output` is `"entries"`. Every key is checked
 * against the permission vocabulary; any error writes nothing.
 */
export async function runAnnotateDocument(input: {
  readonly cwd: string;
  readonly config: PermDockConfig;
  readonly doc: string;
  readonly permissions: string | undefined;
  readonly tenantPath: string | undefined;
  readonly out: string;
  readonly check: boolean;
  readonly dryRun: boolean;
  readonly io: CliIo;
}): Promise<CommandResult> {
  const tenant = input.tenantPath?.replace(/^\{(.*)\}$/u, "$1");
  if (tenant !== undefined && !PARAMETER.test(tenant)) {
    throw new CliError(
      "usage",
      `PermDock CLI: --tenant-path '${input.tenantPath}' must be a path parameter name such as orgId`,
      { code: "invalid_value" },
    );
  }
  const annotate = validateAnnotateConfig(input.config.openapi?.annotate);
  const document = readDocument(input.cwd, input.doc);
  const { tree, modulePath } = await loadTree(
    input.cwd,
    input.config,
    input.permissions,
  );
  const operations = operationsOf(document);
  const byLabel = new Map(operations.map((item) => [item.label, item]));
  const findings: Finding[] = idFindings(
    operations,
    annotate.requireOperationId,
  );
  const skipped = new Set<string>();
  const erroredLabels = new Set<string>();
  const operationMap = operationPermissionsFromOpenApi(document, tree, {
    onSkip(operation, cause) {
      const label = `${operation.method} ${operation.path}`;
      skipped.add(label);
      const node = byLabel.get(label)?.node ?? {};
      const finding = skipFinding(
        operation,
        cause,
        node,
        annotate.onNoPermission,
      );
      if (finding !== undefined) {
        findings.push(finding);
        if (finding.severity === "error") {
          erroredLabels.add(label);
        }
      }
    },
  });
  const entriesByLabel = new Map(
    operationMap
      .entries()
      .map((entry) => [`${entry.method} ${entry.path}`, entry]),
  );
  const configuredTenantPaths = input.config.openapi?.tenantPaths ?? [];
  const isTenant = (path: string): boolean => {
    if (configuredTenantPaths.length > 0) {
      return matchesTenantPaths(path, configuredTenantPaths);
    }
    if (tenant !== undefined) {
      return tenantParameter(path, tenant) !== undefined;
    }
    return false;
  };
  if (annotate.handlerEnforcementScope === "tenant") {
    for (const [label, docOp] of byLabel) {
      const entry = entriesByLabel.get(label);
      const isHandler =
        entry?.enforcement === "handler" ||
        docOp.node["x-permdock-enforcement"] === "handler";
      if (isHandler && !isTenant(docOp.path)) {
        findings.push({
          code: "operation-handler-not-tenant",
          severity: "error",
          message: `${label} is handler-enforced but not under openapi.tenantPaths`,
          fix: "Move the operation under a tenant path or remove x-permdock-enforcement: handler",
          docs: DOCS,
        });
      }
    }
  }
  const routesByLabel = scanRouteInventory(
    input.cwd,
    annotate.routes,
    annotate.routesBase,
    findings,
  );
  checkRouteDocConflicts({
    byLabel,
    entriesByLabel,
    routesByLabel,
    erroredLabels,
    findings,
  });

  if (annotate.output === "entries") {
    const unified = buildUnifiedOperations({
      byLabel,
      entriesByLabel,
      routesByLabel,
      isTenant,
    });
    const renderedExports = selectEntriesExports({
      operations: unified,
      exportsConfig: annotate.exports,
      findings,
    });
    const exportCounts = Object.fromEntries(
      renderedExports.map((record) => [record.name, record.routes.length]),
    );
    const totalEntries = renderedExports.reduce(
      (sum, record) => sum + record.routes.length,
      0,
    );
    const failed = findings.some((finding) => finding.severity === "error");
    const data = {
      out: input.out,
      operations: totalEntries,
      exports: exportCounts,
      skipped: [...skipped].toSorted(byCodePoint),
      written: false,
    };
    if (failed) {
      return { code: 1, output: render(findings), data, findings };
    }
    const permissionsImport =
      annotate.permissionsImport ??
      relativeImport(resolve(input.cwd, input.out), modulePath);
    const file = {
      path: input.out,
      text: operationsEntriesModule(renderedExports, { permissionsImport }),
    };
    const [plan] = planFiles(input.cwd, [file]);
    const drift = plan?.outcome !== "unchanged";
    if (input.check) {
      return {
        code: drift ? 1 : 0,
        output: drift
          ? `${input.out} is stale; run permdock openapi annotate --doc ${input.doc}`
          : `${input.out} is current`,
        data,
        findings,
      };
    }
    if (!input.dryRun) {
      applyFiles(input.cwd, [file]);
    }
    const summary = `${input.dryRun ? "would write" : "wrote"} ${input.out} (${String(totalEntries)} entries across ${String(renderedExports.length)} exports)`;
    return {
      code: 0,
      output: [render(findings), summary]
        .filter((part) => part !== "")
        .join("\n"),
      data: { ...data, written: !input.dryRun },
      findings,
    };
  }

  const routes: AnnotatedRoute[] = [];
  const groups: Record<string, string[]> = {};
  const tenants: Record<string, string> = {};
  for (const entry of operationMap.entries()) {
    const label = `${entry.method} ${entry.path}`;
    routes.push({
      method: entry.method,
      path: entry.path,
      ...(entry.permission === undefined
        ? {}
        : { permission: entry.permission.key }),
      ...(entry.operationId === undefined
        ? {}
        : { operationId: entry.operationId }),
      ...(entry.oauthScopes === undefined
        ? {}
        : { oauthScopes: entry.oauthScopes }),
      ...(entry.enforcement === "handler" ? { check: "handler" } : {}),
    });
    const operation = byLabel.get(label);
    if (operation !== undefined) {
      (groups[groupOf(operation)] ??= []).push(label);
    }
    const param =
      tenant === undefined ? undefined : tenantParameter(entry.path, tenant);
    if (param !== undefined) {
      tenants[label] = param;
    }
    if (tenant !== undefined && param === undefined) {
      findings.push({
        code: "operation-no-tenant",
        severity: "warning",
        message: `${label} has no {${tenant}} path parameter`,
        fix: "Confirm the operation is not tenant-scoped",
        docs: DOCS,
      });
    }
  }
  const extras: OperationsModuleExtras = {
    groups: Object.fromEntries(
      Object.entries(groups)
        .toSorted(([a], [b]) => byCodePoint(a, b))
        .map(([name, labels]) => [name, labels]),
    ),
    tenants,
  };
  const failed = findings.some((finding) => finding.severity === "error");
  const data = {
    out: input.out,
    operations: routes.length,
    groups: extras.groups,
    tenants,
    skipped: [...skipped].toSorted(byCodePoint),
    written: false,
  };
  if (failed) {
    return { code: 1, output: render(findings), data, findings };
  }
  const file = { path: input.out, text: operationsModule(routes, extras) };
  const [plan] = planFiles(input.cwd, [file]);
  const drift = plan?.outcome !== "unchanged";
  if (input.check) {
    return {
      code: drift ? 1 : 0,
      output: drift
        ? `${input.out} is stale; run permdock openapi annotate --doc ${input.doc}`
        : `${input.out} is current`,
      data,
      findings,
    };
  }
  if (!input.dryRun) {
    applyFiles(input.cwd, [file]);
  }
  const summary = `${input.dryRun ? "would write" : "wrote"} ${input.out} (${String(routes.length)} operations, ${String(Object.keys(extras.groups ?? {}).length)} groups)`;
  return {
    code: 0,
    output: [render(findings), summary]
      .filter((part) => part !== "")
      .join("\n"),
    data: { ...data, written: !input.dryRun },
    findings,
  };
}
