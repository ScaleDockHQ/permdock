import type { DoctorFinding, DoctorSource } from "../shared/doctor-types.ts";

const DIRECTIVE = /^(?:\s|\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)*['"]use server['"]/u;
const EXPORT =
  /^export\s+(?:default\s+)?(?:async\s+function\s*\*?\s*(\w+)|const\s+(\w+)\s*=)/gmu;
const GUARDS = ["protectAction", "requirePermission", "getPermission"];
const IDENTIFIER = /^[A-Za-z_$][\w$]*$/u;

/**
 * A call to one of the PermDock guards, to `.assert`, or to a function the app
 * names in `doctor.actionGuards`, with or without type arguments. A name that
 * is not an identifier is left out, so it never becomes part of the pattern.
 */
function guardPattern(actionGuards: readonly string[]): RegExp {
  const names = [...GUARDS, ...actionGuards]
    .filter((name) => IDENTIFIER.test(name))
    .map((name) => name.replaceAll("$", String.raw`\$`));
  return new RegExp(
    String.raw`(?<![\w$])(?:${names.join("|")})\s*(?:<[^()]*>\s*)?\(|\.assert\s*\(`,
    "u",
  );
}

/**
 * PD116: a module with a file-level `'use server'` exports a Server Action that
 * never calls `protectAction`, `requirePermission`, `getPermission`, `assert`
 * or a guard named in `doctor.actionGuards`. Every export of such a module is a
 * public POST endpoint.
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
    for (const [index, match] of exports.entries()) {
      const name = match[1] ?? match[2] ?? "default";
      const start = match.index;
      const end = exports[index + 1]?.index ?? source.text.length;
      if (guard.test(source.text.slice(start, end))) {
        continue;
      }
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
