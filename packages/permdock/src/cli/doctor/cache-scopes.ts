import type { Estree } from "../codemod/ast.ts";
import type { DoctorFinding, DoctorSource } from "../shared/doctor-types.ts";

import { lineIndex, nameOf, nodes, walk } from "../codemod/ast.ts";
import { mayName, parseProgram } from "../source/program.ts";

const FUNCTIONS: ReadonlySet<string> = new Set([
  "FunctionDeclaration",
  "FunctionExpression",
  "ArrowFunctionExpression",
]);

/** Calls that read a permission or build what answers one. */
const READS: ReadonlySet<string> = new Set([
  "can",
  "decide",
  "getPermDock",
  "getPermDockSync",
  "getPermission",
  "getPermissions",
  "requirePermission",
  "snapshotFor",
]);

/** Calls that tag a private entry: `bsb.cached()` tags the session's entries. */
const TAGS: ReadonlySet<string> = new Set([
  "cacheTag",
  "cached",
  "getSnapshot",
]);

const KEYED = /version|fingerprint/iu;
const LAYOUT = /(?:^|[\\/])layout\.[cm]?[jt]sx?$/u;
const PAGE = /(?:^|[\\/])page\.[cm]?[jt]sx?$/u;

type CacheKind = "shared" | "remote" | "private";

/** One function that runs under a cache directive. */
type Scope = {
  readonly kind: CacheKind;
  readonly line: number;
  readonly params: ReadonlySet<string>;
  readonly calls: Set<string>;
};

function directiveOf(body: unknown): CacheKind | undefined {
  for (const statement of nodes(body)) {
    const expression: unknown = Reflect.get(statement, "expression");
    const value: unknown =
      statement.type === "ExpressionStatement" &&
      typeof expression === "object" &&
      expression !== null
        ? Reflect.get(expression, "value")
        : undefined;
    if (typeof value !== "string") {
      return undefined;
    }
    if (value === "use cache") {
      return "shared";
    }
    if (value === "use cache: remote") {
      return "remote";
    }
    if (value === "use cache: private") {
      return "private";
    }
  }
  return undefined;
}

/** Every identifier and key a parameter list names, destructured ones too. */
function namesIn(value: unknown, into: Set<string>): void {
  if (Array.isArray(value)) {
    for (const item of value) {
      namesIn(item, into);
    }
    return;
  }
  if (typeof value !== "object" || value === null) {
    return;
  }
  if (Reflect.get(value, "type") === "Identifier") {
    const name: unknown = Reflect.get(value, "name");
    if (typeof name === "string") {
      into.add(name);
    }
  }
  for (const key of [
    "argument",
    "key",
    "left",
    "elements",
    "properties",
    "value",
  ]) {
    namesIn(Reflect.get(value, key), into);
  }
}

function calleeName(node: Estree): string | undefined {
  const callee = node.callee;
  return callee?.type === "MemberExpression"
    ? nameOf(callee.property)
    : nameOf(callee);
}

/**
 * The functions of `source` that run under a cache directive, each with the
 * names it calls. A file-level directive covers every top-level function. A
 * call belongs to the innermost such function around it.
 */
function cacheScopes(source: DoctorSource): readonly Scope[] {
  if (!mayName(source.text, "use cache")) {
    return [];
  }
  const program = parseProgram(source.file, source.text);
  if (program === undefined) {
    return [];
  }
  const lineAt = lineIndex(source.text);
  const fileKind = directiveOf(program.body);
  const scopes = new Map<Estree, Scope>();
  walk(program, (node, _parent, ancestors) => {
    if (FUNCTIONS.has(node.type ?? "")) {
      const own = directiveOf(Reflect.get(node.body ?? {}, "body"));
      const topLevel = !ancestors.some((ancestor) =>
        FUNCTIONS.has(ancestor.type ?? ""),
      );
      const kind = own ?? (topLevel ? fileKind : undefined);
      if (kind !== undefined) {
        const params = new Set<string>();
        namesIn(Reflect.get(node, "params"), params);
        scopes.set(node, {
          kind,
          line: lineAt(node.start).line,
          params,
          calls: new Set(),
        });
      }
      return;
    }
    if (node.type !== "CallExpression") {
      return;
    }
    const name = calleeName(node);
    const scope = ancestors.findLast((ancestor) => scopes.has(ancestor));
    if (name !== undefined && scope !== undefined) {
      scopes.get(scope)?.calls.add(name);
    }
  });
  return [...scopes.values()];
}

/** The lines of `source` that call `name`, as a function or a member. */
function callLines(source: DoctorSource, name: string): readonly number[] {
  if (!mayName(source.text, name)) {
    return [];
  }
  const program = parseProgram(source.file, source.text);
  if (program === undefined) {
    return [];
  }
  const lineAt = lineIndex(source.text);
  const lines: number[] = [];
  walk(program, (node) => {
    if (node.type === "CallExpression" && calleeName(node) === name) {
      lines.push(lineAt(node.start).line);
    }
  });
  return lines;
}

/**
 * PD141: a `layout` file calls `requirePermission`. A layout does not render
 * again on navigation between its pages and does not stop the segments below it
 * from rendering, so the check neither runs per page nor guards them.
 */
export function pd141(
  sources: readonly DoctorSource[],
): readonly DoctorFinding[] {
  return sources
    .filter((source) => LAYOUT.test(source.file))
    .flatMap((source) =>
      callLines(source, "requirePermission").map((line) => ({
        code: "PD141",
        severity: "warning" as const,
        target: `${source.file}:${String(line)}`,
        message: `${source.file}:${String(line)} calls requirePermission in a layout, which does not render again on navigation and does not stop the pages below it from rendering`,
        fix: "call requirePermission in each page, and keep the layout to PermDockProvider or getPermDock",
      })),
    );
}

/**
 * PD142: a function under `'use cache'` or `'use cache: remote'` reads a
 * permission and takes no parameter named for a version or a fingerprint. Its
 * entry is shared by every caller with the same arguments and survives a role
 * change.
 */
export function pd142(
  sources: readonly DoctorSource[],
): readonly DoctorFinding[] {
  return sources.flatMap((source) =>
    cacheScopes(source)
      .filter(
        (scope) =>
          scope.kind !== "private" &&
          [...scope.calls].some((name) => READS.has(name)) &&
          ![...scope.params].some((name) => KEYED.test(name)),
      )
      .map((scope) => {
        const directive =
          scope.kind === "remote" ? "'use cache: remote'" : "'use cache'";
        return {
          code: "PD142",
          severity: "warning" as const,
          target: `${source.file}:${String(scope.line)}`,
          message: `${source.file}:${String(scope.line)} reads a permission inside ${directive} with no authorization version or grant fingerprint among its parameters, so the entry outlives a role change and is served to every caller with the same arguments`,
          fix: "resolve the subject outside and pass the user id, the authorization version and the tenant as arguments, or make the scope 'use cache: private'",
        };
      }),
  );
}

/**
 * PD143: a `page` file gates with `requirePermission`, `getPermission` or
 * `getPermissions`, and nothing in the project calls `useAuthzSync`, so another
 * member's browser shows the old gate until `stale` passes.
 */
export function pd143(
  sources: readonly DoctorSource[],
): readonly DoctorFinding[] {
  const gates = ["requirePermission", "getPermission", "getPermissions"];
  const gated = sources.find(
    (source) =>
      PAGE.test(source.file) &&
      gates.some((name) => callLines(source, name).length > 0),
  );
  if (
    gated === undefined ||
    sources.some((source) => callLines(source, "useAuthzSync").length > 0)
  ) {
    return [];
  }
  return [
    {
      code: "PD143",
      severity: "info",
      target: "project",
      message: `${gated.file} gates on the server and no component calls useAuthzSync, so after a role change another member's browser keeps the old page until its cached snapshot goes stale`,
      fix: "call useAuthzSync({ on: [trigger] }) from permdock/next/client in a Client Component in the root layout",
    },
  ];
}

/**
 * PD144: a `'use cache: private'` function builds a snapshot with `snapshotFor`
 * and sets no tag, so `updateTag(snapshotTag(sub))` cannot drop the entry.
 */
export function pd144(
  sources: readonly DoctorSource[],
): readonly DoctorFinding[] {
  return sources.flatMap((source) =>
    cacheScopes(source)
      .filter(
        (scope) =>
          scope.kind === "private" &&
          scope.calls.has("snapshotFor") &&
          ![...scope.calls].some((name) => TAGS.has(name)),
      )
      .map((scope) => ({
        code: "PD144",
        severity: "warning" as const,
        target: `${source.file}:${String(scope.line)}`,
        message: `${source.file}:${String(scope.line)} builds a snapshot inside 'use cache: private' and sets no cacheTag, so updateTag(snapshotTag(sub)) cannot drop it and a role change waits for stale to pass`,
        fix: "call cacheTag(snapshotTag(sub)) in the loader, or build the snapshot with getSnapshot(), which tags it",
      })),
  );
}
