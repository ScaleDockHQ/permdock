import { describe, expect, it } from "vitest";

import type { DecisionSink, Principal, SinkEvent } from "../../src/index.ts";

import {
  allow,
  definePermissions,
  definePolicy,
  getPermDockSync,
  resource,
  role,
} from "../../src/index.ts";

type CarePlan = { readonly id: string; readonly patient: string };

const permissions = definePermissions({
  carePlan: resource({
    name: "care_plan",
    actions: ["read"],
    audit: { reads: "logged", purposes: ["treatment", "billing"] },
  }),
  note: resource({ actions: ["read"] }),
});

const policy = definePolicy(permissions, {
  roles: [
    role("nurse", [
      allow(permissions.carePlan.read, { where: { patient: { eq: "p1" } } }),
      allow(permissions.note.read),
    ]),
  ],
  subject: (user: Principal | null) => user,
});

const nurse = {
  principal: { id: "u1", roles: ["nurse"] },
  context: { purpose: ["treatment"] },
};

const rows: readonly CarePlan[] = [
  { id: "c1", patient: "p1" },
  { id: "c2", patient: "p2" },
  { id: "c3", patient: "p1" },
];

function sinkOf(): {
  readonly sink: DecisionSink;
  readonly written: SinkEvent[];
} {
  const written: SinkEvent[] = [];
  return {
    written,
    sink: {
      write: (events) => {
        written.push(...events);
      },
    },
  };
}

function readEvents(written: readonly SinkEvent[]): readonly unknown[] {
  return written
    .filter((event) => event.type === "decision" && event.audit === "read")
    .map((event) =>
      event.type === "decision"
        ? {
            permission: event.permission,
            id: event.resource.id,
            principal: event.subject.principal?.id,
            purpose: event.purpose,
          }
        : undefined,
    );
}

describe("resource audit: { reads: 'logged' }", () => {
  it("keeps the declared purposes on the resource node", () => {
    expect(policy.resources.get("care_plan")?.audit).toStrictEqual({
      reads: "logged",
      purposes: ["treatment", "billing"],
    });
    expect(policy.resources.get("note")?.audit).toBeUndefined();
  });

  it("refuses a malformed audit option", () => {
    const define = (audit: unknown) => () =>
      definePermissions({
        // SAFETY: the test passes malformed input on purpose.
        doc: resource({ actions: ["read"], audit: audit as never }),
      });
    expect(define({ reads: "always", purposes: ["x"] })).toThrow(
      "audit.reads on resource 'doc' must be 'logged'",
    );
    expect(define({ reads: "logged", purposes: [] })).toThrow(
      "audit.purposes on resource 'doc'",
    );
    expect(define({ reads: "logged", purposes: ["Care Plan"] })).toThrow(
      "audit.purposes on resource 'doc'",
    );
    expect(() =>
      definePermissions({
        doc: resource({
          collection: ["list"],
          audit: { reads: "logged", purposes: ["treatment"] },
        }),
      }),
    ).toThrow("logs reads but declares no instance actions");
  });

  it("marks a granted check on a row as a logged read, with actor and purpose", () => {
    const { sink, written } = sinkOf();
    const permdock = getPermDockSync(policy, nurse, { sink });
    expect(permdock.can(permissions.carePlan.read, rows[0])).toBe(true);
    expect(permdock.can(permissions.carePlan.read, rows[1])).toBe(false);
    permdock.can(permissions.note.read, { id: "n1" });
    expect(readEvents(written)).toStrictEqual([
      {
        permission: "carePlan.read",
        id: "c1",
        principal: "u1",
        purpose: ["treatment"],
      },
    ]);
  });

  it("emits one logged read per row filter() returns", () => {
    const { sink, written } = sinkOf();
    const permdock = getPermDockSync(policy, nurse, { sink });
    expect(
      permdock.filter(permissions.carePlan.read, rows).map((row) => row.id),
    ).toStrictEqual(["c1", "c3"]);
    expect(readEvents(written)).toStrictEqual([
      {
        permission: "carePlan.read",
        id: "c1",
        principal: "u1",
        purpose: ["treatment"],
      },
      {
        permission: "carePlan.read",
        id: "c3",
        principal: "u1",
        purpose: ["treatment"],
      },
    ]);
  });
});
