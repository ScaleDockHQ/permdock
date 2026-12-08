import { describe, expect, it } from "vitest";

import type { Snapshot } from "../../src/core/snapshot-types.ts";
import type { Membership } from "../../src/core/subject.ts";

import {
  memoryMembershipSource,
  memoryCustomRoleSource,
  memorySnapshotSource,
} from "../../src/core/memory-sources.ts";
import { compactSnapshot } from "../../src/core/snapshot-compact.ts";
import {
  testMembershipSource,
  testCustomRoleSource,
} from "../../src/testing/conformance/identity.ts";
import { testSnapshotSource } from "../../src/testing/conformance/runtime-stores.ts";

const snapshot: Snapshot = compactSnapshot({
  v: 3,
  issuedAt: "1970-01-01T00:00:01Z",
  subject: { principal: null, context: {} },
  roles: [],
  grants: [],
  tenants: [],
});

const memberships: Record<string, Membership[]> = {
  alice: [{ scope: "organization", id: "o1", roles: ["admin"] }],
  bob: [
    { scope: "organization", id: "o1", roles: ["viewer"] },
    { scope: "tenant", id: "o2", roles: ["member"] },
  ],
};

describe("memoryMembershipSource conformance", () => {
  testMembershipSource(memoryMembershipSource(memberships), {
    principals: [{ id: "alice" }, { id: "bob" }, { id: "nobody" }],
    expect: { ...memberships, nobody: [] },
  });
});

describe("memoryMembershipSource conformance with lastUsed", () => {
  testMembershipSource(
    memoryMembershipSource(memberships, {
      lastUsed: { o1: { alice: 1_700_000_000, carol: 5 }, o2: { bob: 7 } },
    }),
    {
      principals: [{ id: "alice" }, { id: "bob" }, { id: "nobody" }],
      tenant: "o1",
      lastUsed: { alice: 1_700_000_000 },
    },
  );
});

describe("memorySnapshotSource conformance", () => {
  testSnapshotSource(memorySnapshotSource(snapshot));
});

describe("memoryCustomRoleSource conformance", () => {
  testCustomRoleSource(
    memoryCustomRoleSource([
      { tenant: "o1", name: "staff", includes: ["member"] },
      { tenant: "o2", name: "clerk", includes: ["viewer"] },
      { scope: "global", name: "auditor", includes: ["viewer"] },
    ]),
    { tenant: "o1", tenants: ["o2", "o3"], declared: ["member", "viewer"] },
  );
});

describe(memoryMembershipSource, () => {
  it("lists the members of one scope instance", async () => {
    const source = memoryMembershipSource(memberships);
    const members = await source.list?.({ scope: "organization", id: "o1" });
    expect(members?.map((entry) => entry.principal.id)).toStrictEqual([
      "alice",
      "bob",
    ]);
    expect(
      await source.list?.({ scope: "organization", id: "o9" }),
    ).toStrictEqual([]);
  });

  it("returns a copy a caller cannot use to change the source", async () => {
    const source = memoryMembershipSource(memberships);
    const first = await source.membershipsFor({ id: "alice" }, {});
    first.length = 0;
    expect(await source.membershipsFor({ id: "alice" }, {})).toHaveLength(1);
    expect(Object.isFrozen(source)).toBe(true);
  });
});

describe(memorySnapshotSource, () => {
  it("replaces the snapshot and notifies each subscriber until it leaves", async () => {
    const source = memorySnapshotSource(snapshot);
    const next: Snapshot = { ...snapshot, issuedAt: "1970-01-01T00:00:02Z" };
    let calls = 0;
    const unsubscribe = source.subscribe?.(() => {
      calls += 1;
    });
    source.set(next);
    expect(await source.get()).toBe(next);
    expect(calls).toBe(1);
    unsubscribe?.();
    source.set("aaa.bbb.ccc");
    expect(await source.get()).toBe("aaa.bbb.ccc");
    expect(calls).toBe(1);
  });
});

describe(memoryCustomRoleSource, () => {
  it("keeps global roles apart from tenant roles", async () => {
    const source = memoryCustomRoleSource([
      { tenant: "o1", name: "staff", includes: ["member"] },
      { scope: "global", name: "auditor", includes: ["viewer"] },
    ]);
    expect(
      (await source.rolesFor("o1")).map((role) => role.name),
    ).toStrictEqual(["staff"]);
    expect(await source.rolesFor("o2")).toStrictEqual([]);
    expect(
      (await source.globalRoles?.())?.map((role) => role.name),
    ).toStrictEqual(["auditor"]);
  });
});
