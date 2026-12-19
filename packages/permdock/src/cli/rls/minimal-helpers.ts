import type { SqlDeclaration } from "../sql/declarative.ts";

import { parseSqlDeclarations, renderDeclarative } from "../sql/declarative.ts";
import { stampSqlOutput } from "../sql/digest.ts";

export type RetentionReason =
  | "policy"
  | "provider-requires"
  | "hook"
  | "external-reference"
  | "explicit-retain"
  | "dependency";

export type RetainedEmptyHelper = {
  readonly name: string;
  readonly reasons: readonly RetentionReason[];
};

export type MinimizeHelpersOptions = {
  /** Emitted policy SQL that calls helpers. */
  readonly policySql?: string;
  /** Helper names required by the runtime provider (`requires`). */
  readonly providerRequires?: readonly string[];
  /** Hook function names (such as `custom_access_token_hook` and its helpers). */
  readonly hooks?: readonly string[];
  /**
   * External SQL texts (hand-written policies, views, RPCs) referencing
   * helpers.
   */
  readonly externalSql?: readonly string[];
  /** Explicitly retained helper function names (`rls.retainHelpers`). */
  readonly retain?: readonly string[];
};

export type MinimizeHelpersResult = {
  readonly sql: string;
  readonly kept: readonly string[];
  readonly dropped: readonly string[];
  readonly retainedEmptyHelpers: readonly RetainedEmptyHelper[];
};

const EMPTY_BODY_PATTERNS: readonly RegExp[] = [
  /\bas\s+\$\$\s*select\s+false\s*;?\s*\$\$/iu,
  /\bas\s+\$\$\s*select\s+[^;]*\bwhere\s+false\s*;?\s*\$\$/iu,
  /\bas\s+\$\$\s*begin\s+return\s*;\s*end\s*;?\s*\$\$/iu,
  /\bas\s+\$\$\s*select\s+'\{\}'::\w+\[\]\s*;?\s*\$\$/iu,
];

/**
 * Whether a function declaration is an empty or deny-all stub (for example
 * `select false` or `where false`). A referenced deny-all stub is never
 * disposable: dropping it would break callers or change fail-closed semantics.
 */
export function isEmptyHelper(decl: SqlDeclaration): boolean {
  if (decl.id.kind !== "function") {
    return false;
  }
  return EMPTY_BODY_PATTERNS.some((pattern) => pattern.test(decl.sql));
}

function normalizeHelperName(raw: string): string {
  const cleaned = raw.replaceAll('"', "").trim().toLowerCase();
  const paren = cleaned.indexOf("(");
  const withoutArgs = paren === -1 ? cleaned : cleaned.slice(0, paren);
  const dot = withoutArgs.lastIndexOf(".");
  return dot === -1 ? withoutArgs : withoutArgs.slice(dot + 1);
}

function escapeRegex(text: string): string {
  return text.replaceAll(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

function sqlReferencesName(sql: string, name: string): boolean {
  if (sql === "" || !sql.toLowerCase().includes(name)) {
    return false;
  }
  return new RegExp(`\\b${escapeRegex(name)}\\s*\\(`, "iu").test(sql);
}

function addReason(
  map: Map<string, Set<RetentionReason>>,
  name: string,
  reason: RetentionReason,
): void {
  const set = map.get(name) ?? new Set<RetentionReason>();
  set.add(reason);
  map.set(name, set);
}

function directFunctionDeps(
  decl: SqlDeclaration,
  current: string,
  fnNames: ReadonlySet<string>,
): readonly string[] {
  const found = new Set<string>();
  for (const dep of decl.dependencies) {
    if (!dep.startsWith("function:")) {
      continue;
    }
    const depName = normalizeHelperName(dep.slice("function:".length));
    if (fnNames.has(depName)) {
      found.add(depName);
    }
  }
  for (const candidate of fnNames) {
    if (candidate !== current && sqlReferencesName(decl.sql, candidate)) {
      found.add(candidate);
    }
  }
  return [...found];
}

/**
 * Minimizes a helpers SQL document by keeping only functions reachable from
 * emitted policies, provider `requires`, hooks, external SQL references, and
 * explicitly retained names (plus every transitive dependency and structural
 * schema/table/view/type object they depend on).
 *
 * Never infers that a referenced deny-all stub is disposable; reports every
 * retained empty/deny-all helper with the reason(s) it was kept.
 */
export function minimizeHelpers(
  helpersSql: string,
  options: MinimizeHelpersOptions = {},
): MinimizeHelpersResult {
  const doc = parseSqlDeclarations(helpersSql);
  const fnDecls = doc.declarations.filter(
    (decl) => decl.id.kind === "function",
  );
  const fnNames = new Set(fnDecls.map((decl) => decl.id.name.toLowerCase()));
  const reasonsByName = new Map<string, Set<RetentionReason>>();

  const policySql = options.policySql ?? "";
  const externalJoined = (options.externalSql ?? []).join("\n");
  const providerSet = new Set(
    (options.providerRequires ?? []).map(normalizeHelperName),
  );
  const hookSet = new Set((options.hooks ?? []).map(normalizeHelperName));
  const retainSet = new Set((options.retain ?? []).map(normalizeHelperName));

  for (const name of fnNames) {
    if (sqlReferencesName(policySql, name)) {
      addReason(reasonsByName, name, "policy");
    }
    if (providerSet.has(name)) {
      addReason(reasonsByName, name, "provider-requires");
    }
    if (hookSet.has(name)) {
      addReason(reasonsByName, name, "hook");
    }
    if (sqlReferencesName(externalJoined, name)) {
      addReason(reasonsByName, name, "external-reference");
    }
    if (retainSet.has(name)) {
      addReason(reasonsByName, name, "explicit-retain");
    }
  }

  // Transitive closure over function dependencies and body references.
  const queue = [...reasonsByName.keys()];
  const visited = new Set<string>(queue);
  const declsByFnName = new Map<string, SqlDeclaration[]>();
  for (const decl of fnDecls) {
    const name = decl.id.name.toLowerCase();
    const list = declsByFnName.get(name) ?? [];
    list.push(decl);
    declsByFnName.set(name, list);
  }

  while (queue.length > 0) {
    const current = queue.shift();
    if (current === undefined) {
      break;
    }
    const overloads = declsByFnName.get(current) ?? [];
    for (const decl of overloads) {
      for (const depName of directFunctionDeps(decl, current, fnNames)) {
        addReason(reasonsByName, depName, "dependency");
        if (!visited.has(depName)) {
          visited.add(depName);
          queue.push(depName);
        }
      }
    }
  }

  // Keep structural objects (schemas, extensions, types, tables, views, indexes,
  // triggers on kept tables) plus every kept function.
  const keptDeclarations = doc.declarations.filter((decl) => {
    if (decl.id.kind !== "function") {
      return true;
    }
    return reasonsByName.has(decl.id.name.toLowerCase());
  });

  const kept = [...reasonsByName.keys()].toSorted();
  const dropped = [...fnNames]
    .filter((name) => !reasonsByName.has(name))
    .toSorted();

  const retainedEmptyHelpers: RetainedEmptyHelper[] = [];
  const seenEmpty = new Set<string>();
  for (const decl of keptDeclarations) {
    const name = decl.id.name.toLowerCase();
    if (!isEmptyHelper(decl) || seenEmpty.has(name)) {
      continue;
    }
    seenEmpty.add(name);
    const reasons = [...(reasonsByName.get(name) ?? [])].toSorted();
    retainedEmptyHelpers.push({ name, reasons });
  }
  retainedEmptyHelpers.sort((a, b) => a.name.localeCompare(b.name));

  const rendered = renderDeclarative({
    header: doc.header,
    declarations: keptDeclarations,
    upgrades: doc.upgrades,
    externalExtensions: doc.externalExtensions,
  });

  return { sql: stampSqlOutput(rendered), kept, dropped, retainedEmptyHelpers };
}
