import type { RlsFixture } from "../fixtures.ts";
import type { RlsPersona } from "../types.ts";
import type { InProcess } from "./verify-pgtap.ts";

import { configError } from "../core/errors.ts";
import { rowId } from "./verify-pgtap.ts";

/** A fixture run as one persona: the persona's subject, the fixture's row. */
export type PersonaFixture = RlsFixture & { readonly persona?: string };

/** The id an anonymous persona's findings carry, since it has no subject id. */
const ANONYMOUS_ID = "anon";

function personaSubject(
  name: string,
  persona: RlsPersona,
): RlsFixture["subject"] {
  if (persona === "anonymous") {
    return { id: ANONYMOUS_ID, anonymous: true };
  }
  if (typeof persona !== "object" || typeof persona.id !== "string") {
    throw configError(
      `PermDock CLI: rls.verify.personas.${name} must be 'anonymous' or a subject with an id`,
    );
  }
  return persona;
}

/**
 * Each fixture as written, then once per persona. A fixture's `personas` map
 * becomes that persona's `expected`; a name it uses that the config does not
 * declare is a config error, so a typo cannot pass silently.
 */
export function withPersonas(
  fixtures: readonly RlsFixture[],
  personas: Readonly<Record<string, RlsPersona>> | undefined,
): readonly PersonaFixture[] {
  const names = Object.keys(personas ?? {});
  for (const [index, fixture] of fixtures.entries()) {
    for (const name of Object.keys(fixture.personas ?? {})) {
      if (!names.includes(name)) {
        throw configError(
          `PermDock CLI: fixture ${String(index)} names persona ${name}, which rls.verify.personas does not declare`,
        );
      }
    }
  }
  if (personas === undefined || names.length === 0) {
    return fixtures;
  }
  const subjects = names.map(
    (name) =>
      [name, personaSubject(name, personas[name] ?? "anonymous")] as const,
  );
  return fixtures.flatMap((fixture): PersonaFixture[] => [
    fixture,
    ...subjects.map(([name, subject]) => {
      const expected = fixture.personas?.[name];
      const { expected: _own, personas: _all, ...rest } = fixture;
      return {
        ...rest,
        subject,
        persona: name,
        ...(expected === undefined ? {} : { expected }),
      };
    }),
  ]);
}

/**
 * The access matrix: one line per fixture row and action, one cell per persona
 * with the outcome `can()` gave. The database run reports any cell where
 * Postgres disagrees as a `parity-mismatch` finding.
 */
export function accessMatrix(
  fixtures: readonly PersonaFixture[],
  inProcess: readonly InProcess[],
): readonly string[] {
  const rows = new Map<string, string[]>();
  for (const [index, fixture] of fixtures.entries()) {
    const status = inProcess[index];
    if (fixture.persona === undefined || status === undefined) {
      continue;
    }
    const label = `${fixture.action} ${String(rowId(fixture.row))}`;
    const cells = rows.get(label) ?? [];
    cells.push(
      `${fixture.persona} ${status.kind === "opaque" ? "opaque" : status.granted ? "granted" : "denied"}`,
    );
    rows.set(label, cells);
  }
  return rows.size === 0
    ? []
    : [
        "access matrix (in process; a parity-mismatch finding marks a cell the database decides differently):",
        ...[...rows].map(([label, cells]) => `  ${label}: ${cells.join(", ")}`),
      ];
}
