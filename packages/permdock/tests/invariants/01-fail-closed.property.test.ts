import type { Arbitrary } from "fast-check";

import {
  anything,
  constantFrom,
  integer,
  oneof,
  property,
  record,
} from "fast-check";
import { describe, expect, it } from "vitest";

import type { DecisionEvent } from "../../src/core/event-types.ts";
import type { Decision, PermDock } from "../../src/index.ts";
import type { DocUser, Malformed, PolicySpec } from "../support/arbitraries.ts";

import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";
import { getPermDockSync } from "../../src/index.ts";
import {
  ACTIONS,
  buildPolicy,
  docPermissions,
  heldRolesArbitrary,
  malformedDataArbitrary,
  policySpecArbitrary,
  rowsArbitrary,
} from "../support/arbitraries.ts";
import { assertProperty } from "../support/property.ts";

/**
 * Invariant 1 as a search: whatever the row, the user or the permission, `can`
 * and `decide` never throw, answer one of three outcomes that a listener hears
 * once per call, and a grant whose closure throws never grants.
 */

const RUNS = 300;
const OUTCOMES = ["granted", "denied", "approval-required"];

type Case = {
  readonly spec: PolicySpec;
  readonly roles: readonly string[];
  readonly row: Malformed;
  readonly action: (typeof ACTIONS)[number];
};

function caseOf(row: Arbitrary<Malformed>): Arbitrary<Case> {
  return policySpecArbitrary.chain((spec) =>
    record({
      spec: constantFrom(spec),
      roles: heldRolesArbitrary(spec),
      row,
      action: constantFrom(...ACTIONS),
    }),
  );
}

/** A row, or a malformed value, built inside the property. */
const anyRow: Arbitrary<Malformed> = oneof(
  rowsArbitrary.map(([row]): Malformed => ({ make: () => row })),
  malformedDataArbitrary,
);

/** A user and a permission that a caller with a bug could pass. */
const garbageUser: Arbitrary<Malformed> = oneof(
  malformedDataArbitrary,
  record({ id: anything(), roles: malformedDataArbitrary }).map(
    ({ id, roles }): Malformed => ({
      make: () => ({ id, roles: roles.make() }),
    }),
  ),
);
const garbagePermission: Arbitrary<Malformed> = oneof(
  malformedDataArbitrary,
  record({ key: anything(), resource: anything(), action: anything() }).map(
    (value): Malformed => ({ make: () => value }),
  ),
  constantFrom(
    { key: "doc.read", resource: "doc", action: "read", scope: "x" },
    { key: "doc.delete", resource: "doc", action: "delete" },
  ).map((value): Malformed => ({ make: () => value })),
);

function permdockFor(spec: PolicySpec, user: unknown): PermDock {
  // SAFETY: the user is garbage on purpose; the policy must deny, not throw.
  return getPermDockSync(buildPolicy(spec), user as DocUser);
}

/** The client instance built from `permdock`'s snapshot. */
function clientOf(permdock: PermDock): PermDock {
  return fromSnapshot(parseSnapshot(JSON.stringify(permdock.snapshot())));
}

/**
 * `can` and `decide` on one call, checked for the fail-closed contract: neither
 * throws, `decide` answers one of three outcomes, and a listener hears exactly
 * one event per call with that outcome, even when the evaluation threw.
 */
function expectClosed(
  permdock: PermDock,
  permission: unknown,
  row: unknown,
  instance: "server" | "client" = "server",
): Decision {
  // SAFETY: the permission may be garbage on purpose.
  const reference = permission as typeof docPermissions.doc.read;
  const heard: string[] = [];
  const stop = permdock.on("decision", (event) => {
    // SAFETY: the instance emits a DecisionEvent on every 'decision' event.
    heard.push((event as DecisionEvent).outcome);
  });
  const decision = permdock.decide(reference, row);
  const granted = permdock.can(reference, row);
  stop();
  expect(OUTCOMES).toContain(decision.outcome);
  expect(granted).toBe(decision.outcome === "granted");
  // A client instance built from a snapshot emits no events.
  expect(heard).toStrictEqual(
    instance === "server" ? [decision.outcome, decision.outcome] : [],
  );
  return decision;
}

describe("invariant 1: fail-closed, as a property", () => {
  it("never throws and answers one of three outcomes for any row", async () => {
    await assertProperty(
      property(caseOf(anyRow), ({ spec, roles, row, action }) => {
        const permdock = permdockFor(spec, { id: "u1", roles });
        expectClosed(permdock, docPermissions.doc[action], row.make());
        expectClosed(
          clientOf(permdock),
          docPermissions.doc[action],
          row.make(),
          "client",
        );
      }),
      RUNS,
    );
  });

  it("never throws and never grants for a garbage user or permission", async () => {
    await assertProperty(
      property(
        caseOf(anyRow),
        garbageUser,
        garbagePermission,
        ({ spec, roles, row, action }, user, permission) => {
          const odd = permdockFor(spec, user.make());
          expectClosed(odd, docPermissions.doc[action], row.make());
          const permdock = permdockFor(spec, { id: "u1", roles });
          expect(
            expectClosed(permdock, permission.make(), row.make()).outcome,
          ).toBe("denied");
        },
      ),
      RUNS,
    );
  });

  it("treats an allow whose closure throws as absent", async () => {
    await assertProperty(
      property(
        caseOf(anyRow),
        integer({ min: 0, max: 4 }),
        ({ spec, roles, row, action }, at) => {
          const index = Math.min(at, spec.length);
          const withThrow: PolicySpec =
            index < spec.length
              ? spec.map((grants, position) =>
                  position === index
                    ? [
                        ...grants,
                        { effect: "allow", action, closure: "throws" },
                      ]
                    : grants,
                )
              : [...spec, [{ effect: "allow", action, closure: "throws" }]];
          const held = [...roles, `r${String(index)}`];
          const before = expectClosed(
            permdockFor(spec, { id: "u1", roles: held }),
            docPermissions.doc[action],
            row.make(),
          );
          const after = expectClosed(
            permdockFor(withThrow, { id: "u1", roles: held }),
            docPermissions.doc[action],
            row.make(),
          );
          expect(after.outcome).toBe(before.outcome);
        },
      ),
      RUNS,
    );
  });

  it("denies when a held role's deny closure throws", async () => {
    await assertProperty(
      property(caseOf(anyRow), ({ spec, roles, row, action }) => {
        const withThrow: PolicySpec = [
          ...spec,
          [{ effect: "deny", action, closure: "throws" }],
        ];
        const held = [...roles, `r${String(spec.length)}`];
        const decision = expectClosed(
          permdockFor(withThrow, { id: "u1", roles: held }),
          docPermissions.doc[action],
          row.make(),
        );
        expect(decision.outcome).toBe("denied");
      }),
      RUNS,
    );
  });

  it("denies a row whose proxy throws on every read", () => {
    const permdock = permdockFor([[{ effect: "allow", action: "read" }]], {
      id: "u1",
      roles: ["r0"],
    });
    const row = new Proxy(
      {},
      {
        has: () => {
          throw new Error("has throws");
        },
      },
    );
    for (const instance of [permdock, clientOf(permdock)]) {
      expect(instance.decide(docPermissions.doc.read, row).outcome).toBe(
        "denied",
      );
    }
  });

  it("denies a value that is not a permission", () => {
    const permdock = permdockFor([[{ effect: "allow", action: "read" }]], {
      id: "u1",
      roles: ["r0"],
    });
    expect(expectClosed(permdock, undefined, {}).outcome).toBe("denied");
    expect(
      expectClosed(clientOf(permdock), undefined, {}, "client").outcome,
    ).toBe("denied");
  });
});
