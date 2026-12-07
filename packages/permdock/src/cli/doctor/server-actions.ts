import type { DoctorFinding, DoctorSource } from "../shared/doctor-types.ts";

const DIRECTIVE = /^(?:\s|\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)*['"]use server['"]/u;
/**
 * A top-level `function` or `const`, exported or not, at the start of a line.
 * Each one ends where the next one starts.
 */
const DECLARATION =
  /^(export\s+(?:default\s+)?)?(?:async\s+)?(?:function\s*\*?\s*(\w+)|const\s+(\w+)\s*=)/gmu;
const GUARDS = ["protectAction", "requirePermission", "getPermission"];
const IDENTIFIER = /^[A-Za-z_$][\w$]*$/u;

/**
 * A call to one of the PermDock guards, to `.assert`, or to a function the app
 * names in `doctor.actionGuards` or the module declares as a guarded helper,
 * with or without type arguments. A name that is not an identifier is left out,
 * so it never becomes part of the pattern.
 */
function guardPattern(names: readonly string[]): RegExp {
  const listed = [...GUARDS, ...names]
    .filter((name) => IDENTIFIER.test(name))
    .map((name) => name.replaceAll("$", String.raw`\$`));
  return new RegExp(
    String.raw`(?<![\w$])(?:${listed.join("|")})\s*(?:<[^()]*>\s*)?\(|\.assert\s*\(`,
    "u",
  );
}

type Declaration = {
  readonly name: string;
  readonly exported: boolean;
  readonly start: number;
  readonly body: string;
};

function declarations(text: string): readonly Declaration[] {
  const matches = [...text.matchAll(DECLARATION)];
  return matches.map((match, index) => {
    const end = matches[index + 1]?.index ?? text.length;
    return {
      name: match[2] ?? match[3] ?? "default",
      exported: match[1] !== undefined,
      start: match.index,
      body: text.slice(match.index, end),
    };
  });
}

/**
 * The guard pattern for one module: the listed guards plus each function the
 * module declares whose body calls a guard, followed through helpers that call
 * other guarded helpers.
 */
function moduleGuard(
  decls: readonly Declaration[],
  actionGuards: readonly string[],
): RegExp {
  const guarded = new Set<string>();
  let pattern = guardPattern(actionGuards);
  let grew = true;
  while (grew) {
    grew = false;
    for (const decl of decls) {
      if (!guarded.has(decl.name) && pattern.test(decl.body)) {
        guarded.add(decl.name);
        grew = true;
      }
    }
    pattern = guardPattern([...actionGuards, ...guarded]);
  }
  return pattern;
}

/**
 * PD116: a module with a file-level `'use server'` exports a Server Action that
 * never calls `protectAction`, `requirePermission`, `getPermission`, `assert`
 * or a guard named in `doctor.actionGuards`, directly or through a function the
 * same module declares that does. Every export of such a module is a public
 * POST endpoint.
 */
export function pd116(
  sources: readonly DoctorSource[],
  actionGuards: readonly string[] = [],
): readonly DoctorFinding[] {
  const findings: DoctorFinding[] = [];
  for (const source of sources) {
    if (!DIRECTIVE.test(source.text)) {
      continue;
    }
    const decls = declarations(source.text);
    const guard = moduleGuard(decls, actionGuards);
    for (const decl of decls) {
      if (!decl.exported || guard.test(decl.body)) {
        continue;
      }
      const { name, start } = decl;
      const line = source.text.slice(0, start).split("\n").length;
      findings.push({
        code: "PD116",
        severity: "warning",
        target: `${source.file}:${String(line)}`,
        message: `Server Action ${name} at ${source.file}:${String(line)} is exported from a 'use server' module and checks no permission: anyone who can reach the page can POST to it`,
        fix: "wrap it with protectAction(permission, { input })(handler), call requirePermission(permission, data) first, or name the app's own guard in doctor.actionGuards",
      });
    }
  }
  return findings;
}
