import type { AnnotatedRoute } from "../../openapi/annotate-routes.ts";
import type { Estree } from "../codemod/ast.ts";

import { nameOf, nodes } from "../codemod/ast.ts";
import { parseSync } from "../core/optional.ts";

const METHODS: ReadonlySet<string> = new Set([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
  "QUERY",
]);

const TAG = /@(\w+)\s+([^\n*]+)/gu;

const DYNAMIC = /^\[{1,2}(?:\.\.\.)?([^\]]+)\]{1,2}$/u;

/** One exported HTTP method handler discovered in a route module. */
export type RouteHandlerExport = {
  readonly method: string;
  readonly path: string;
  readonly file: string;
  readonly source: string;
  readonly declarationSource: string;
  readonly permission?: string;
  readonly check?: "kernel" | "handler";
  readonly oauthScopes?: readonly string[];
};

/** Result of scanning a route module for exported HTTP method handlers. */
export type RouteHandlersResult =
  | { readonly ok: true; readonly handlers: readonly RouteHandlerExport[] }
  | { readonly ok: false; readonly errors: readonly string[] };

/**
 * The HTTP path of an App Router `route` file: `app/orgs/[org]/posts/route.ts`
 * is `/orgs/{org}/posts`, `app/route.ts` is `/`, and an optional catch-all
 * `[[...slug]]` is `{slug}`.
 */
export function routePath(file: string): string | undefined {
  const normalized = file.replaceAll("\\", "/");
  const match = /(?:^|\/)app(?:\/(.+))?\/route\.[cm]?[jt]sx?$/u.exec(
    normalized,
  );
  if (match === null) {
    return undefined;
  }
  const path = (match[1] ?? "")
    .split("/")
    .filter((segment) => segment !== "" && !segment.startsWith("("))
    .map((segment) => {
      const name = DYNAMIC.exec(segment)?.[1];
      return name === undefined ? segment : `{${name}}`;
    })
    .join("/");
  return `/${path}`;
}

/**
 * Strips a leading route prefix on a segment boundary (`"/api"` from
 * `"/api/v1/x"`).
 */
export function stripRouteBase(path: string, base: string | undefined): string {
  if (base === undefined) {
    return path;
  }
  const trimmed = base.replaceAll(/^\/+|\/+$/gu, "");
  if (trimmed === "") {
    return path;
  }
  const prefix = `/${trimmed}`;
  if (path === prefix) {
    return "/";
  }
  return path.startsWith(`${prefix}/`) ? path.slice(prefix.length) : path;
}

function tagsOf(block: string): Omit<AnnotatedRoute, "method" | "path"> {
  let permission: string | undefined;
  let check: "kernel" | "handler" | undefined;
  let oauthScopes: readonly string[] | undefined;
  for (const match of block.matchAll(TAG)) {
    const name = match[1];
    const value = (match[2] ?? "").trim();
    if (name === "permission" && value !== "") {
      permission = value.split(/\s+/u)[0];
    } else if (
      name === "permissionCheck" &&
      (value === "kernel" || value === "handler")
    ) {
      check = value;
    } else if (name === "oauthScopes" && value !== "") {
      const scopes = value.split(/[\s,]+/u).filter((item) => item !== "");
      if (scopes.length > 0) {
        oauthScopes = scopes;
      }
    }
  }
  return {
    ...(permission === undefined ? {} : { permission }),
    ...(check === undefined ? {} : { check }),
    ...(oauthScopes === undefined ? {} : { oauthScopes }),
  };
}

type Comment = {
  readonly type: string;
  readonly value: string;
  readonly start: number;
  readonly end: number;
};

/** The body of the JSDoc block that ends right before `at`, past white space. */
function docBefore(
  text: string,
  comments: readonly Comment[],
  at: number,
): string | undefined {
  const comment = comments.findLast((item) => item.end <= at);
  return comment?.type === "Block" &&
    comment.value.startsWith("*") &&
    text.slice(comment.end, at).trim() === ""
    ? comment.value
    : undefined;
}

/** The top-level statement and declarator that declare `name`, without `export`. */
function declarationOf(
  program: Estree,
  name: string,
): { readonly statement: Estree; readonly sliceNode: Estree } | undefined {
  for (const statement of nodes(program.body)) {
    if (
      statement.type === "FunctionDeclaration" &&
      nameOf(statement.id ?? undefined) === name
    ) {
      return { statement, sliceNode: statement };
    }
    if (statement.type === "VariableDeclaration") {
      const declarator = nodes(statement.declarations).find(
        (item) => nameOf(item.id ?? undefined) === name,
      );
      if (declarator !== undefined) {
        return { statement, sliceNode: declarator };
      }
    }
  }
  return undefined;
}

/** Each exported handler method with the nodes for its JSDoc and source slice. */
function handlers(
  program: Estree,
): {
  readonly method: string;
  readonly documented: readonly Estree[];
  readonly sliceNode: Estree;
}[] {
  const found: {
    readonly method: string;
    readonly documented: readonly Estree[];
    readonly sliceNode: Estree;
  }[] = [];
  for (const statement of nodes(program.body)) {
    if (statement.type !== "ExportNamedDeclaration") {
      continue;
    }
    const declaration = statement.declaration;
    if (declaration?.type === "FunctionDeclaration") {
      const name = nameOf(declaration.id ?? undefined);
      if (name !== undefined && METHODS.has(name)) {
        found.push({
          method: name,
          documented: [statement],
          sliceNode: declaration,
        });
      }
    } else if (declaration?.type === "VariableDeclaration") {
      for (const item of nodes(declaration.declarations)) {
        const name = nameOf(item.id ?? undefined);
        if (name !== undefined && METHODS.has(name)) {
          found.push({
            method: name,
            documented: [statement],
            sliceNode: item,
          });
        }
      }
    }
    if (statement.source !== null && statement.source !== undefined) {
      continue;
    }
    for (const specifier of nodes(statement.specifiers)) {
      const method = nameOf(specifier.exported);
      const local = nameOf(specifier.local);
      if (method === undefined || !METHODS.has(method)) {
        continue;
      }
      const target =
        local === undefined ? undefined : declarationOf(program, local);
      found.push({
        method,
        documented:
          target === undefined ? [statement] : [target.statement, statement],
        sliceNode: target === undefined ? statement : target.sliceNode,
      });
    }
  }
  return found;
}

/**
 * Every exported HTTP method handler in `source`, whether or not it carries
 * `@permission` comments. Returns `{ ok: false, errors }` when the parser
 * rejects the module.
 */
export function routeHandlersFromSource(
  file: string,
  source: string,
  options: { readonly base?: string } = {},
): RouteHandlersResult {
  const rawPath = routePath(file);
  if (rawPath === undefined) {
    return { ok: true, handlers: [] };
  }
  const path = stripRouteBase(rawPath, options.base);
  const parsed = parseSync(file, source);
  const errors = parsed.errors
    .filter((error) => {
      // `Severity` is an ambient const enum, which isolated modules cannot reference.
      const severity: string = error.severity;
      return severity === "Error";
    })
    .map((error) => error.message);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  // SAFETY: Estree is an all-optional view of the Oxc program, whose nodes all carry `start` and `end`.
  const program = parsed.program as unknown as Estree;
  const comments: readonly Comment[] = parsed.comments;
  const discovered: RouteHandlerExport[] = [];
  for (const { method, documented, sliceNode } of handlers(program)) {
    const doc = documented
      .map((node) => docBefore(source, comments, node.start))
      .find((item) => item !== undefined);
    const tags = tagsOf(doc ?? "");
    discovered.push({
      method,
      path,
      file: file.replaceAll("\\", "/"),
      source,
      declarationSource: source.slice(sliceNode.start, sliceNode.end),
      ...tags,
    });
  }
  return { ok: true, handlers: discovered };
}

/**
 * Operations declared on route handlers in `source`: each exported `GET`,
 * `POST`, … (a function, a `const`, or `export { handler as GET }`) takes the
 * JSDoc block directly above its declaration. A file the parser rejects
 * declares none.
 */
export function routesFromSource(
  file: string,
  source: string,
): readonly AnnotatedRoute[] {
  const result = routeHandlersFromSource(file, source);
  if (!result.ok) {
    return [];
  }
  const routes: AnnotatedRoute[] = [];
  for (const handler of result.handlers) {
    if (handler.permission === undefined && handler.oauthScopes === undefined) {
      continue;
    }
    routes.push({
      method: handler.method,
      path: handler.path,
      ...(handler.permission === undefined
        ? {}
        : { permission: handler.permission }),
      ...(handler.check === undefined ? {} : { check: handler.check }),
      ...(handler.oauthScopes === undefined
        ? {}
        : { oauthScopes: handler.oauthScopes }),
    });
  }
  return routes;
}
