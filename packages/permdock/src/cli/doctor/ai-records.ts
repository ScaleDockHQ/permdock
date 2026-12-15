import type { Estree } from "../codemod/ast.ts";
import type { DoctorFinding, DoctorSource } from "../shared/doctor-types.ts";

import { nameOf, walk } from "../codemod/ast.ts";
import { parseTree } from "../core/optional.ts";
import { mayName } from "../source/program.ts";

const SINK = "aiRecordSink";
const OVERSIGHT = "oversight";
/** Calls that open or answer an approval request. */
const APPROVALS: readonly string[] = [
  "approvalsHandler",
  "requestApproval",
  "resolveApproval",
  "resolveCibaApproval",
  "resumeDecision",
];

const WATCHED: readonly string[] = [SINK, OVERSIGHT, ...APPROVALS];

/** The watched functions a file calls, by name or as a member. */
function callsIn(source: DoctorSource): ReadonlySet<string> {
  const calls = new Set<string>();
  if (!WATCHED.some((name) => mayName(source.text, name))) {
    return calls;
  }
  // SAFETY: Estree is an all-optional view of the Oxc program, whose nodes all carry `start` and `end`.
  const program = parseTree(source.file, source.text)
    .program as unknown as Estree;
  walk(program, (node) => {
    if (node.type !== "CallExpression") {
      return;
    }
    const callee = node.callee;
    const name = nameOf(
      callee?.type === "MemberExpression" ? callee.property : callee,
    );
    if (name !== undefined && WATCHED.includes(name)) {
      calls.add(name);
    }
  });
  return calls;
}

/**
 * PD168: `doctor.aiRecords` says the project is a high-risk AI system, and no
 * source records its decisions with `aiRecordSink` (Article 12), or the project
 * uses approvals and no source hands a resolved request to the sink's
 * `oversight` (Article 14). It reads the calls only: whether every instance
 * gets the sink, and whether the storage keeps the records, is for you to
 * show.
 */
export function pd168(
  sources: readonly DoctorSource[],
): readonly DoctorFinding[] {
  const calls = new Set(sources.flatMap((source) => [...callsIn(source)]));
  if (!calls.has(SINK)) {
    return [
      {
        code: "PD168",
        severity: "error",
        target: "permdock.config",
        message:
          "doctor.aiRecords is set and no source calls aiRecordSink, so the decisions of the AI system are not recorded (EU AI Act Article 12)",
        fix: "pass aiRecordSink({ system, write }) from permdock/server as the sink",
      },
    ];
  }
  if (calls.has(OVERSIGHT) || !APPROVALS.some((name) => calls.has(name))) {
    return [];
  }
  return [
    {
      code: "PD168",
      severity: "warning",
      target: "permdock.config",
      message:
        "the project uses approvals and no source calls the aiRecordSink's oversight(request), so the log does not show who approved or stopped an action (EU AI Act Article 14)",
      fix: "call sink.oversight(request) once a request is approved, rejected or expired",
    },
  ];
}
