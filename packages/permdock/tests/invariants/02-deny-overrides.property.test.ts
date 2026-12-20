import type { Arbitrary } from "fast-check";

import { constantFrom, property, record, shuffledSubarray } from "fast-check";
import { describe, expect, it } from "vitest";

import type { Decision } from "../../src/index.ts";
import type { GrantSpec, PolicySpec } from "../support/arbitraries.ts";

import { evaluateCondition } from "../../src/conditions/condition-evaluate.ts";
import { getPermDockSync } from "../../src/index.ts";
import {
  ACTIONS,
  buildPolicy,
  conditionArbitrary,
  docPermissions,
  grantSpecArbitrary,
  heldRolesArbitrary,
  policySpecArbitrary,
  rowsArbitrary,
} from "../support/arbitraries.ts";
import { assertProperty } from "../support/property.ts";

/**
 * Invariant 2 as a search: allows OR together and any matching deny wins,
 * whatever the order of roles and grants.
 */

const RUNS = 300;

type Case = {
  readonly spec: PolicySpec;
  readonly roles: readonly string[];
  readonly row: unknown;
  readonly action: (typeof ACTIONS)[number];
};

const caseArbitrary: Arbitrary<Case> = policySpecArbitrary.chain((spec) =>
  record({
    spec: constantFrom(spec),
    roles: heldRolesArbitrary(spec),
    row: rowsArbitrary.map(([row]) => row),
    action: constantFrom(...ACTIONS),
  }),
);

function decide(
  spec: PolicySpec,
  roles: readonly string[],
  action: Case["action"],
  row: unknown,
): Decision {
  const permdock = getPermDockSync(buildPolicy(spec), { id: "u1", roles });
  return permdock.decide(docPermissions.doc[action], row);
}

/**
 * How many denies for `action` in the held roles match `row`: one with no
 * condition, a closure that answers true or throws, or a `where` that holds.
 */
function matchingDenies(
  spec: PolicySpec,
  roles: readonly string[],
  action: Case["action"],
  row: unknown,
): number {
  const permdock = getPermDockSync(buildPolicy(spec), { id: "u1", roles });
  return spec
    .filter((_grants, index) => roles.includes(`r${String(index)}`))
    .flat()
    .filter(
      (grant) =>
        grant.effect === "deny" &&
        grant.action === action &&
        (grant.closure === undefined
          ? grant.where === undefined ||
            evaluateCondition(grant.where, row, permdock.subject)
          : grant.closure !== false),
    ).length;
}

/** The denial reasons of `decision`, in a fixed order. */
function reasonsOf(decision: Decision): readonly string[] {
  return decision.outcome === "denied"
    ? decision.denials.map((denial) => denial.reason).toSorted()
    : [];
}

/** `spec` with `grant` added to role `index`, or to a new role past the end. */
function withGrant(
  spec: PolicySpec,
  index: number,
  grant: GrantSpec,
): PolicySpec {
  return index < spec.length
    ? spec.map((grants, at) => (at === index ? [...grants, grant] : grants))
    : [...spec, [grant]];
}

describe("invariant 2: deny overrides allow, as a property", () => {
  it("decides the same whatever the order of roles, grants and held roles", async () => {
    await assertProperty(
      property(
        caseArbitrary.chain((input) =>
          record({
            input: constantFrom(input),
            order: shuffledSubarray([...input.spec.keys()], {
              minLength: input.spec.length,
            }),
            grantOrders: record(
              Object.fromEntries(
                input.spec.map((grants, index) => [
                  String(index),
                  shuffledSubarray([...grants.keys()], {
                    minLength: grants.length,
                  }),
                ]),
              ),
            ),
            held: shuffledSubarray([...input.roles], {
              minLength: input.roles.length,
            }),
          }),
        ),
        ({ input, order, grantOrders, held }) => {
          const before = decide(
            input.spec,
            input.roles,
            input.action,
            input.row,
          );
          // Role names follow their index, so a reordered policy renames its
          // roles and the held roles are renamed with them.
          const rename = new Map(
            order.map((from, to) => [`r${String(from)}`, `r${String(to)}`]),
          );
          const shuffled: PolicySpec = order.map((from) => {
            const grants = input.spec[from] ?? [];
            const indices = grantOrders[String(from)] ?? [];
            return indices.flatMap((at) => {
              const grant = grants[at];
              return grant === undefined ? [] : [grant];
            });
          });
          const after = decide(
            shuffled,
            held.map((name) => rename.get(name) ?? name),
            input.action,
            input.row,
          );
          expect(after.outcome).toBe(before.outcome);
          // With two matching denies the reported reason is the first one
          // met, which order may change; otherwise the reasons are the same.
          if (
            matchingDenies(input.spec, input.roles, input.action, input.row) < 2
          ) {
            expect(reasonsOf(after)).toStrictEqual(reasonsOf(before));
          }
        },
      ),
      RUNS,
    );
  });

  it("denies when a deny in a held role matches the row", async () => {
    await assertProperty(
      property(
        caseArbitrary,
        conditionArbitrary(3, { minChildren: 1 }),
        ({ spec, roles, row, action }, where) => {
          const target = roles.find((name) => name !== "ghost");
          const index =
            target === undefined ? spec.length : Number(target.slice(1));
          const held =
            target === undefined
              ? [...roles, `r${String(spec.length)}`]
              : roles;
          const added = withGrant(spec, index, {
            effect: "deny",
            action,
            where,
          });
          const permdock = getPermDockSync(buildPolicy(added), {
            id: "u1",
            roles: held,
          });
          const decision = permdock.decide(docPermissions.doc[action], row);
          if (evaluateCondition(where, row, permdock.subject)) {
            expect(decision.outcome).toBe("denied");
          }
        },
      ),
      RUNS,
    );
  });

  it("never turns a granted into a denial by adding an allow", async () => {
    await assertProperty(
      property(
        caseArbitrary,
        grantSpecArbitrary,
        ({ spec, roles, row, action }, extra) => {
          const before = decide(spec, roles, action, row);
          const index = Number(
            (roles[0] ?? "r0").replace("ghost", "0").slice(1),
          );
          const after = decide(
            withGrant(spec, index, { ...extra, effect: "allow", action }),
            roles,
            action,
            row,
          );
          if (before.outcome === "granted") {
            expect(after.outcome).toBe("granted");
          }
        },
      ),
      RUNS,
    );
  });

  it("never turns a denial into a grant by adding a deny", async () => {
    await assertProperty(
      property(
        caseArbitrary,
        grantSpecArbitrary,
        ({ spec, roles, row, action }, extra) => {
          const before = decide(spec, roles, action, row);
          const index = Number(
            (roles[0] ?? "r0").replace("ghost", "0").slice(1),
          );
          const { approval: _approval, ...rest } = extra;
          const after = decide(
            withGrant(spec, index, { ...rest, effect: "deny", action }),
            roles,
            action,
            row,
          );
          if (before.outcome === "denied") {
            expect(after.outcome).toBe("denied");
          }
          if (before.outcome === "approval-required") {
            expect(after.outcome).not.toBe("granted");
          }
        },
      ),
      RUNS,
    );
  });

  // A counterexample the order property found, kept as an example.
  it("grants through a plain allow whatever its order with an approval allow", () => {
    const plain: GrantSpec = { effect: "allow", action: "update" };
    const approval: GrantSpec = { ...plain, approval: true };
    const row = { id: "r0", s: null, n: null, b: null, at: null, tags: null };
    for (const grants of [
      [plain, approval],
      [approval, plain],
    ]) {
      expect(decide([grants], ["r0"], "update", row).outcome).toBe("granted");
    }
  });
});
