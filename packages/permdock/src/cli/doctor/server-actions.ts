import type { Estree } from "../codemod/ast.ts";
import type { DoctorFinding, DoctorSource } from "../shared/doctor-types.ts";

import { child, nodes } from "../codemod/ast.ts";
import { parseProgram } from "../source/program.ts";

const DIRECTIVE = /^(?:\s|\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)*['"]use server['"]/u;
const EXPORT =
  /^export\s+(?:default\s+)?(?:async\s+function\s*\*?\s*(\w+)|const\s+(\w+)\s*=)/gmu;
const GUARDS = ["protectAction", "requirePermission", "getPermission"];
/**
 * An identifier, where `*` stands for any run of identifier characters. It
 * needs one letter, `_` or `$`, so `*` alone never makes every call a guard.
 */
const NAME_PATTERN = /^(?=[^A-Za-z_$]*[A-Za-z_$])[A-Za-z_$*][\w$*]*$/u;

/** `name` as a pattern source: `*` matches any identifier characters. */
function namePattern(name: string): string {
  return name
    .replaceAll("$", String.raw`\$`)
    .replaceAll("*", String.raw`[\w$]*`);
}

/**
 * A call to one of `names`, with or without type arguments. `member` also
 * accepts a call through a member, `guards.name(`.
 */
function callPattern(names: readonly string[], member: boolean): string {
  const before = member ? String.raw`(?<![\w$])` : String.raw`(?<![\w$.])`;
  return String.raw`${before}(?:${names.join("|")})\s*(?:<[^()]*>\s*)?\(`;
}

/**
 * A call to one of the PermDock guards, to `.assert`, or to a function the app
 * names in `doctor.actionGuards`, with or without type arguments. A name may
 * use `*` for any identifier characters (`tenant*Action`). A name that is not
 * an identifier pattern is left out, so it never becomes part of the pattern.
 */
function guardPattern(actionGuards: readonly string[]): RegExp {
  const names = [...GUARDS, ...actionGuards]
    .filter((name) => NAME_PATTERN.test(name))
    .map((name) => namePattern(name));
  return new RegExp(String.raw`${callPattern(names, true)}|\.assert\s*\(`, "u");
}

function functionInit(node: Estree | null | undefined): Estree | undefined {
  let current = node ?? undefined;
  while (
    current?.type === "TSAsExpression" ||
    current?.type === "TSSatisfiesExpression" ||
    current?.type === "ParenthesizedExpression"
  ) {
    current = child(current, "expression");
  }
  return current?.type === "ArrowFunctionExpression" ||
    current?.type === "FunctionExpression"
    ? current
    : undefined;
}

/**
 * The module's top-level functions by name, with the text of each: function
 * declarations and `const` bindings to a function, exported or not.
 */
function topLevelFunctions(source: DoctorSource): ReadonlyMap<string, string> {
  const program = parseProgram(source.file, source.text);
  const out = new Map<string, string>();
  for (const statement of nodes(program?.body)) {
    const declaration =
      statement.type === "ExportNamedDeclaration" ||
      statement.type === "ExportDefaultDeclaration"
        ? (child(statement, "declaration") ?? undefined)
        : statement;
    if (
      declaration?.type === "FunctionDeclaration" &&
      typeof declaration.id?.name === "string"
    ) {
      out.set(
        declaration.id.name,
        source.text.slice(declaration.start, declaration.end),
      );
    }
    for (const declarator of nodes(declaration?.declarations)) {
      const init = functionInit(declarator.init);
      if (init !== undefined && typeof declarator.id?.name === "string") {
        out.set(declarator.id.name, source.text.slice(init.start, init.end));
      }
    }
  }
  return out;
}

/** Whether `text` calls a function of `names` other than `self`, unqualified. */
function callsOneOf(
  text: string,
  names: ReadonlySet<string>,
  self: string,
): boolean {
  const others = [...names]
    .filter((name) => name !== self)
    .map((name) => namePattern(name));
  return (
    others.length > 0 && new RegExp(callPattern(others, false), "u").test(text)
  );
}

/**
 * The module's own functions that reach a guard: they call one, or call another
 * function of the module that does.
 */
function guardedHelpers(
  source: DoctorSource,
  guarded: (text: string) => boolean,
): ReadonlySet<string> {
  const functions = topLevelFunctions(source);
  const reach = new Set<string>();
  let grew = true;
  while (grew) {
    grew = false;
    for (const [name, body] of functions) {
      if (
        !reach.has(name) &&
        (guarded(body) || callsOneOf(body, reach, name))
      ) {
        reach.add(name);
        grew = true;
      }
    }
  }
  return reach;
}

/**
 * PD116: a module with a file-level `'use server'` exports a Server Action that
 * never calls `protectAction`, `requirePermission`, `getPermission`, `assert`
 * or a guard named in `doctor.actionGuards`, directly or through a function of
 * the same module. Every export of such a module is a public POST endpoint.
 */
export function pd116(
  sources: readonly DoctorSource[],
  actionGuards: readonly string[] = [],
): readonly DoctorFinding[] {
  const findings: DoctorFinding[] = [];
  const guard = guardPattern(actionGuards);
  for (const source of sources) {
    if (!DIRECTIVE.test(source.text)) {
      continue;
    }
    const exports = [...source.text.matchAll(EXPORT)];
    let helpers: ReadonlySet<string> | undefined;
    for (const [index, match] of exports.entries()) {
      const name = match[1] ?? match[2] ?? "default";
      const start = match.index;
      const end = exports[index + 1]?.index ?? source.text.length;
      const block = source.text.slice(start, end);
      if (guard.test(block)) {
        continue;
      }
      // Parsed only for a module with an export its text leaves unguarded.
      helpers ??= guardedHelpers(source, (text) => guard.test(text));
      if (callsOneOf(block, helpers, name)) {
        continue;
      }
      const line = source.text.slice(0, start).split("\n").length;
      findings.push({
        code: "PD116",
        severity: "warning",
        target: `${source.file}:${String(line)}`,
        message: `Server Action ${name} at ${source.file}:${String(line)} is exported from a 'use server' module and checks no permission: anyone who can reach the page can POST to it`,
        fix: "wrap it with protectAction(permission, { input })(handler), call requirePermission(permission, data) first, or name the app's own guard in doctor.actionGuards, where tenant*Action matches every name of that shape",
      });
    }
  }
  return findings;
}
