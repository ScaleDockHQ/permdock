import { describe, expect, it } from "vitest";

import { getPermDock } from "../../src/index.ts";
import {
  checkInstantGate,
  roleChangeFixture,
} from "../../src/testing/index.ts";
import { policy } from "../fixtures/quick-start.ts";

describe(roleChangeFixture, () => {
  it("serves the new memberships and version after a change, and fires the trigger", async () => {
    const fixture = roleChangeFixture({
      u1: [{ scope: "tenant", id: "o1", roles: ["member"] }],
    });
    let fired = 0;
    const off = fixture.trigger(() => {
      fired += 1;
    });

    const before = await getPermDock(
      policy,
      { id: "u1", orgId: "o1", roles: [] },
      { memberships: fixture.memberships },
    );
    expect(before.subject.principal?.memberships).toHaveLength(1);
    expect(fixture.version("u1")).toBe(0);

    expect(fixture.change("u1", [])).toBe(1);
    expect(fired).toBe(1);
    const after = await getPermDock(
      policy,
      { id: "u1", orgId: "o1", roles: [] },
      { memberships: fixture.memberships },
    );
    expect(after.subject.principal?.memberships ?? []).toHaveLength(0);
    await expect(
      Promise.resolve(fixture.memberships.version?.({ id: "u1" })),
    ).resolves.toBe(1);

    off();
    fixture.change("u1", []);
    expect(fired).toBe(1);
  });

  it("lists the members of a scope instance", async () => {
    const fixture = roleChangeFixture({
      u1: [{ scope: "tenant", id: "o1", roles: ["member"] }],
      u2: [{ scope: "tenant", id: "o2", roles: ["member"] }],
    });
    await expect(
      Promise.resolve(
        fixture.memberships.list?.({ scope: "tenant", id: "o1" }),
      ),
    ).resolves.toStrictEqual([
      {
        principal: { id: "u1" },
        membership: { scope: "tenant", id: "o1", roles: ["member"] },
      },
    ]);
  });
});

describe(checkInstantGate, () => {
  const page = { name: "page" };
  const instant = async (
    given: typeof page,
    run: () => Promise<void>,
  ): Promise<void> => {
    expect(given).toBe(page);
    await run();
  };

  it("reads the gate in the shell and after it settled", async () => {
    const shown = [false, true];
    const order: string[] = [];
    await expect(
      checkInstantGate({
        page,
        instant,
        navigate: () => {
          order.push("navigate");
          return Promise.resolve();
        },
        settle: () => {
          order.push("settle");
          return Promise.resolve();
        },
        shows: () => Promise.resolve(shown.shift() ?? false),
      }),
    ).resolves.toStrictEqual({ shell: false, settled: true });
    expect(order).toStrictEqual(["navigate", "settle"]);
  });

  it("throws when the shell showed content the request hid", async () => {
    const shown = [true, false];
    await expect(
      checkInstantGate({
        page,
        instant,
        navigate: () => Promise.resolve(),
        shows: () => Promise.resolve(shown.shift() ?? false),
      }),
    ).rejects.toThrow(/carried a grant the caller no longer holds/u);
  });
});
