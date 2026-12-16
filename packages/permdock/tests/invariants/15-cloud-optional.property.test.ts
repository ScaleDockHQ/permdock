import type { Arbitrary } from "fast-check";

import { asyncProperty, constantFrom, oneof, record, string } from "fast-check";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ApprovalStore } from "../../src/approvals/types.ts";
import type {
  DecisionSink,
  SnapshotSource,
} from "../../src/core/interfaces.ts";
import type { Snapshot } from "../../src/core/snapshot-types.ts";
import type { Decision, PermDock } from "../../src/index.ts";
import type { Fault, PolicySpec } from "../support/arbitraries.ts";

import { resumeDecision } from "../../src/approvals/helpers.ts";
import { memoryApprovalStore } from "../../src/approvals/store.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { memorySnapshotSource } from "../../src/core/memory-sources.ts";
import { memoryDecisionSink } from "../../src/core/sink.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";
import { getPermDockSync } from "../../src/index.ts";
import { memorySnapshotStorage } from "../../src/react-native/storage.ts";
import { connectSource, nativeStore } from "../../src/react-native/store.ts";
import { testApprovalStore } from "../../src/testing/conformance/approvals.ts";
import {
  testDecisionSink,
  testSnapshotSource,
} from "../../src/testing/conformance/runtime-stores.ts";
import {
  ACTIONS,
  buildPolicy,
  docPermissions,
  faultArbitrary,
  faulty,
  heldRolesArbitrary,
  policySpecArbitrary,
  rowsArbitrary,
} from "../support/arbitraries.ts";
import { assertAsyncProperty } from "../support/property.ts";

/**
 * Invariant 15 as a search: a sink, an approval store or a snapshot source that
 * throws, rejects, never settles or answers garbage leaves every decision as
 * the in-process default makes it. The defaults themselves pass the conformance
 * runners first.
 */

const RUNS = 100;
/** What a faulty store may answer in place of the default's decision. */
const ALLOWED_INSTEAD: Readonly<Record<Fault["kind"], string>> = {
  throws: "threw",
  rejects: "threw",
  // Core waits `DEFAULT_APPROVAL_TIMEOUT`, then denies.
  hangs: "denied:approval-unavailable",
  // A garbage value can be a proxy that throws when awaited.
  garbage: "threw",
};
const ROW = { id: "r0", s: null, n: null, b: null, at: null, tags: null };
/** Longer than any retry or timeout a store call could wait for. */
const SETTLE_MS = 120_000;

type Case = {
  readonly spec: PolicySpec;
  readonly roles: readonly string[];
  readonly rows: readonly unknown[];
  readonly action: (typeof ACTIONS)[number];
};

const caseArbitrary: Arbitrary<Case> = policySpecArbitrary.chain((spec) =>
  record({
    spec: constantFrom(spec),
    roles: heldRolesArbitrary(spec),
    rows: rowsArbitrary,
    action: constantFrom(...ACTIONS),
  }),
);

function serverFor(
  spec: PolicySpec,
  roles: readonly string[],
  sink?: DecisionSink,
): PermDock {
  return getPermDockSync(
    buildPolicy(spec),
    { id: "u1", roles },
    sink === undefined ? {} : { sink },
  );
}

/** Every method of a store or sink misbehaves as `fault` says. */
function faultyObject<T>(fault: Fault, methods: readonly string[]): T {
  const method = faulty(fault);
  // SAFETY: a hostile implementation on purpose; each method answers `fault`.
  return Object.fromEntries(methods.map((name) => [name, method])) as T;
}

/**
 * The outcome `promise` settles to within `SETTLE_MS` of fake time, with the
 * reason of a denial that has one, `"threw"` when it rejects, or `"hung"` when
 * it never settles.
 */
async function settled(promise: Promise<Decision>): Promise<string> {
  let result = "hung";
  void promise.then(
    (decision) => {
      const reason =
        decision.outcome === "denied" ? decision.denials[0]?.reason : undefined;
      result = reason === undefined ? decision.outcome : `denied:${reason}`;
    },
    () => {
      result = "threw";
    },
  );
  await vi.advanceTimersByTimeAsync(SETTLE_MS);
  return result;
}

function outcomes(
  permdock: PermDock,
  action: Case["action"],
  rows: readonly unknown[],
): string[] {
  return rows.map(
    (row) => permdock.decide(docPermissions.doc[action], row).outcome,
  );
}

describe("invariant 15: the in-process defaults pass their conformance runners", () => {
  testDecisionSink(memoryDecisionSink());
  testApprovalStore(memoryApprovalStore());
  testSnapshotSource(
    memorySnapshotSource(
      serverFor([[{ effect: "allow", action: "read" }]], ["r0"]).snapshot(),
    ),
  );
});

describe("invariant 15: the cloud is never on the decision path, as a property", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("decides the same with a faulty sink as with none", async () => {
    await assertAsyncProperty(
      asyncProperty(
        caseArbitrary,
        faultArbitrary,
        async ({ spec, roles, rows, action }, fault) => {
          const expected = outcomes(serverFor(spec, roles), action, rows);
          const sink = faultyObject<DecisionSink>(fault, ["write", "flush"]);
          const permdock = serverFor(spec, roles, sink);
          expect(outcomes(permdock, action, rows)).toStrictEqual(expected);
          for (const [index, row] of rows.entries()) {
            expect(permdock.can(docPermissions.doc[action], row)).toBe(
              expected[index] === "granted",
            );
          }
          await vi.advanceTimersByTimeAsync(SETTLE_MS);
          expect(outcomes(permdock, action, rows)).toStrictEqual(expected);
        },
      ),
      RUNS,
    );
  });

  it("resumes the same with a faulty approval store as with an empty memory store", async () => {
    await assertAsyncProperty(
      asyncProperty(
        caseArbitrary,
        faultArbitrary,
        oneof(constantFrom("none", "own"), string({ maxLength: 40 })),
        async ({ spec, roles, rows, action }, fault, tokenKind) => {
          const permdock = serverFor(spec, roles);
          const permission = docPermissions.doc[action];
          const store = faultyObject<ApprovalStore>(fault, [
            "create",
            "get",
            "getById",
            "resolve",
            "list",
            "expire",
            "consume",
            "cancel",
          ]);
          for (const row of rows) {
            const decision = permdock.decide(permission, row);
            const own =
              decision.outcome === "approval-required" ? decision.token : "t";
            const token =
              tokenKind === "none"
                ? undefined
                : tokenKind === "own"
                  ? own
                  : tokenKind;
            const resume = (with_: ApprovalStore): Promise<Decision> =>
              resumeDecision({
                decision,
                permission,
                subject: permdock.subject,
                store: with_,
                resource: { type: "doc", id: "r0" },
                adapter: "property",
                token,
              });
            const expected = await settled(resume(memoryApprovalStore()));
            const actual = await settled(resume(store));
            // A store that fails may make the call reject, which adapters
            // answer as a failure (tests/a2a pins it), and one that never
            // settles denies once core's timeout runs out. None ever answers
            // a decision the empty in-process store would not, and none
            // stalls the call.
            expect(actual).not.toBe("hung");
            if (actual !== ALLOWED_INSTEAD[fault.kind]) {
              expect(actual).toBe(expected);
            }
            expect(vi.getTimerCount()).toBe(0);
          }
        },
      ),
      RUNS,
    );
  });

  it("keeps the current snapshot when the source is faulty", async () => {
    await assertAsyncProperty(
      asyncProperty(
        caseArbitrary,
        faultArbitrary,
        async ({ spec, roles, rows, action }, fault) => {
          const snapshot = serverFor(spec, roles).snapshot();
          const expected = outcomes(
            fromSnapshot(parseSnapshot(JSON.stringify(snapshot))),
            action,
            rows,
          );
          const store = nativeStore({
            snapshot,
            storage: memorySnapshotStorage(),
            subjectId: "u1",
          });
          const listeners = new Set<() => void>();
          const source: SnapshotSource = {
            // SAFETY: a hostile source on purpose; `get` answers `fault`.
            get: faulty(fault) as SnapshotSource["get"],
            subscribe: (listener) => {
              listeners.add(listener);
              return () => {
                listeners.delete(listener);
              };
            },
          };
          const disconnect = connectSource(store, source);
          for (const listener of listeners) {
            listener();
          }
          await vi.advanceTimersByTimeAsync(SETTLE_MS);
          expect(outcomes(store.get(), action, rows)).toStrictEqual(expected);
          disconnect();
        },
      ),
      RUNS,
    );
  });

  it("keeps the current snapshot when the source answers a value that is not one", async () => {
    const snapshot = serverFor(
      [[{ effect: "allow", action: "read" }]],
      ["r0"],
    ).snapshot();
    const store = nativeStore({
      snapshot,
      storage: memorySnapshotStorage(),
      subjectId: "u1",
    });
    const disconnect = connectSource(store, {
      // SAFETY: a source that answers a value that is not a snapshot, on purpose.
      get: () => ({ v: 3 }) as unknown as Snapshot,
    });
    await vi.advanceTimersByTimeAsync(SETTLE_MS);
    expect(store.get().can(docPermissions.doc.read, ROW)).toBe(true);
    disconnect();
  });
});
