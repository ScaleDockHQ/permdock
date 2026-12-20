import { describe, expect, it } from "vitest";

import { accessSummary } from "../../src/core/access-summary.ts";
import { decideActions } from "../../src/core/decide-actions.ts";
import { decidePlan } from "../../src/core/decide-plan.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import {
  decideInternalsOf,
  deriveInternalsOf,
  forwardInternals,
  internalsOf,
  listInternalsOf,
} from "../../src/core/internals.ts";
import { defineOperations } from "../../src/core/operations.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { whoCan } from "../../src/core/who-can.ts";
import { composeWraps, wrapPermDock } from "../../src/core/wrap.ts";
import { getPermDockSync as getPdpPermDockSync } from "../../src/pdp/create.ts";
import {
  adminUser,
  memberUser,
  otherPost,
  ownPost,
  permissions,
  policy,
} from "../fixtures/quick-start.ts";

const operations = defineOperations(permissions, {
  updatePost: {
    permission: permissions.post.update,
    data: (input: { readonly id: string }) =>
      input.id === ownPost.id ? ownPost : otherPost,
  },
});

describe("wrapper parity and internal capability forwarding", () => {
  it("preserves decisions, feature functions and narrow internals across wrapPermDock, composeWraps and derivations", async () => {
    const base = getPermDockSync(policy, memberUser);
    const wrapped = wrapPermDock(base, () => ({}));
    const chained = composeWraps(
      (inner) => wrapPermDock(inner, () => ({})),
      (inner) => wrapPermDock(inner, () => ({})),
    )?.(base);

    expect(chained).toBeDefined();
    for (const candidate of [wrapped, chained ?? wrapped]) {
      expect(internalsOf(candidate)).toBeDefined();
      expect(decideInternalsOf(candidate)).toBeDefined();
      expect(listInternalsOf(candidate)).toBeDefined();
      expect(deriveInternalsOf(candidate)).toBeDefined();

      expect(candidate.can(permissions.post.update, ownPost)).toBe(
        base.can(permissions.post.update, ownPost),
      );
      expect(candidate.can(permissions.post.update, otherPost)).toBe(
        base.can(permissions.post.update, otherPost),
      );
      expect(candidate.decide(permissions.post.update, ownPost).outcome).toBe(
        base.decide(permissions.post.update, ownPost).outcome,
      );
      expect(candidate.decide(permissions.post.update, otherPost).outcome).toBe(
        base.decide(permissions.post.update, otherPost).outcome,
      );

      for (const scoped of [
        candidate.tenant("acme"),
        candidate.team("red"),
        candidate.within("tenant", "acme"),
        await candidate.derive({}),
      ]) {
        expect(decideInternalsOf(scoped)).toBeDefined();
        expect(listInternalsOf(scoped)).toBeDefined();
        expect(deriveInternalsOf(scoped)).toBeDefined();
      }

      const [baseActions, candidateActions] = await Promise.all([
        decideActions(base, [permissions.post.update], [ownPost, otherPost]),
        decideActions(
          candidate,
          [permissions.post.update],
          [ownPost, otherPost],
        ),
      ]);
      expect(
        candidateActions.map((row) =>
          row.actions.map((action) => action.outcome),
        ),
      ).toStrictEqual(
        baseActions.map((row) => row.actions.map((action) => action.outcome)),
      );

      const [basePlan, candidatePlan] = await Promise.all([
        decidePlan(base, operations, [
          { operation: "updatePost", input: { id: ownPost.id } },
          { operation: "updatePost", input: { id: otherPost.id } },
        ]),
        decidePlan(candidate, operations, [
          { operation: "updatePost", input: { id: ownPost.id } },
          { operation: "updatePost", input: { id: otherPost.id } },
        ]),
      ]);
      expect(candidatePlan.outcome).toBe(basePlan.outcome);
      expect(
        candidatePlan.steps.map((step) => step.decision.outcome),
      ).toStrictEqual(basePlan.steps.map((step) => step.decision.outcome));

      const baseWho = await whoCan(base, permissions.post.update, ownPost);
      const candidateWho = await whoCan(
        candidate,
        permissions.post.update,
        ownPost,
      );
      expect(candidateWho).toStrictEqual(baseWho);

      expect(await accessSummary(candidate, memberUser.id)).toStrictEqual(
        await accessSummary(base, memberUser.id),
      );
    }
  });

  it("forwards internal capabilities on PdpPermDock and its derivations", async () => {
    const base = getPermDockSync(policy, memberUser);
    const pdp = getPdpPermDockSync(policy, memberUser);

    expect(internalsOf(pdp)).toBeDefined();
    expect(decideInternalsOf(pdp)).toBeDefined();
    expect(listInternalsOf(pdp)).toBeDefined();
    expect(deriveInternalsOf(pdp)).toBeDefined();

    expect(await pdp.can(permissions.post.update, ownPost)).toBe(
      base.can(permissions.post.update, ownPost),
    );
    expect(await pdp.can(permissions.post.update, otherPost)).toBe(
      base.can(permissions.post.update, otherPost),
    );
    expect((await pdp.decide(permissions.post.update, ownPost)).outcome).toBe(
      base.decide(permissions.post.update, ownPost).outcome,
    );

    for (const scoped of [
      pdp.tenant("acme"),
      pdp.team("red"),
      pdp.within("tenant", "acme"),
      await pdp.derive({}),
    ]) {
      expect(decideInternalsOf(scoped)).toBeDefined();
      expect(listInternalsOf(scoped)).toBeDefined();
      expect(deriveInternalsOf(scoped)).toBeDefined();
    }
  });

  it("never fabricates internals for snapshot instances and fails closed on server-only helpers", async () => {
    const server = getPermDockSync(policy, adminUser);
    const snapshot = fromSnapshot(server.snapshot());
    const forwarded = forwardInternals(snapshot, { subject: snapshot.subject });

    expect(internalsOf(snapshot)).toBeUndefined();
    expect(decideInternalsOf(forwarded)).toBeUndefined();
    expect(listInternalsOf(forwarded)).toBeUndefined();
    expect(deriveInternalsOf(forwarded)).toBeUndefined();

    // Snapshots do not carry server internals, so `whoCan` fails closed with an empty incomplete list.
    const holders = await whoCan(snapshot, permissions.post.update, ownPost);
    expect(holders).toStrictEqual({
      permission: permissions.post.update.key,
      holders: [],
      complete: false,
    });

    // `accessSummary` returns null when called on a snapshot instance.
    expect(await accessSummary(snapshot, adminUser.id)).toBeNull();

    // `decidePlan` still evaluates via the snapshot's public `decide` method without throwing.
    const plan = await decidePlan(snapshot, operations, [
      { operation: "updatePost", input: { id: ownPost.id } },
    ]);
    expect(plan.outcome).toBe("granted");
  });
});
