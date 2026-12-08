import { describe, expect, it } from "vitest";

import type { Decision } from "../../src/core/decision.ts";
import type { Principal } from "../../src/core/subject.ts";

import { accessOutcome } from "../../src/core/access-outcome.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow, deny } from "../../src/core/grant-builders.ts";
import { anyone } from "../../src/core/grantee.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { role } from "../../src/core/role-builder.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";

const permissions = definePermissions({
  project: resource({
    actions: ["read", "delete"],
    collection: ["list"],
    relations: { org: { field: "orgId", memberOf: "tenant" } },
  }),
  platform: resource({ collection: ["read", "manage"] }),
});

const policy = definePolicy(permissions, {
  scopes: { tenant: { key: "orgId" } },
  subject: (user: Principal | null) => user,
  roles: [
    role(
      "member",
      [
        allow(permissions.project.read),
        allow(permissions.project.list),
        allow(permissions.project.delete),
      ],
      { on: "tenant" },
    ),
    role("support", [allow(permissions.platform.read)]),
  ],
  grants: [
    deny(permissions.project.delete, { to: anyone(), where: { locked: true } }),
  ],
});

/** A member of `globex`, with `acme` suspended. */
const elsewhere: Principal = {
  id: "u1",
  memberships: [{ scope: "tenant", id: "globex", roles: ["member"] }],
  suspendedIn: ["acme"],
};

/** `acme` was the only tenant, and it is suspended. */
const only: Principal = { id: "u2", memberships: [], suspendedIn: ["acme"] };

/** Every membership row in `acme` is disabled. */
const disabled: Principal = {
  id: "u3",
  memberships: [{ scope: "tenant", id: "globex", roles: ["member"] }],
  disabledIn: ["acme"],
};

const support: Principal = {
  id: "u4",
  roles: ["support"],
  memberships: [],
  suspendedIn: ["acme"],
};

const row = { id: "p1", orgId: "acme" };

type Path = "decide" | "can" | "explain" | "snapshot" | "snapshot-can";

const paths: readonly Path[] = [
  "decide",
  "can",
  "explain",
  "snapshot",
  "snapshot-can",
];

function reasons(decision: Decision): readonly string[] {
  return decision.outcome === "denied"
    ? decision.denials.map((denial) => denial.reason)
    : [decision.outcome];
}

function decideOn(
  path: Path,
  user: Principal | null,
  tenant: string | undefined,
  permission: (typeof permissions.project)["read" | "delete"] = permissions
    .project.read,
  data: unknown = row,
): readonly string[] | boolean {
  const options = tenant === undefined ? {} : { tenant };
  const live = getPermDockSync(policy, user, options);
  const client = (): ReturnType<typeof fromSnapshot> =>
    fromSnapshot(parseSnapshot(JSON.stringify(live.snapshot())), options);
  switch (path) {
    case "decide":
      // SAFETY: the rows under test are plain objects the resource has no schema for.
      return reasons(live.decide(permission, data as never));
    case "can":
      // SAFETY: as above.
      return live.can(permission, data as never);
    case "explain":
      // SAFETY: as above.
      return reasons(live.explain(permission, data as never));
    case "snapshot":
      // SAFETY: as above.
      return reasons(client().decide(permission, data as never));
    case "snapshot-can":
      // SAFETY: as above.
      return client().can(permission, data as never);
    default: {
      const never: never = path;
      return never;
    }
  }
}

function expected(path: Path, reason: string): readonly string[] | boolean {
  return path === "can" || path === "snapshot-can" ? false : [reason];
}

describe("the suspended denial reason", () => {
  it.each(paths)(
    "answers suspended for a tenant in suspendedIn, where a role is held elsewhere: %s",
    (path) => {
      expect(decideOn(path, elsewhere, "acme")).toStrictEqual(
        expected(path, "suspended"),
      );
    },
  );

  it.each(paths)(
    "answers suspended when the suspended tenant was the only one: %s",
    (path) => {
      expect(decideOn(path, only, "acme")).toStrictEqual(
        expected(path, "suspended"),
      );
    },
  );

  it.each(paths)("answers suspended for a tenant in disabledIn: %s", (path) => {
    expect(decideOn(path, disabled, "acme")).toStrictEqual(
      expected(path, "suspended"),
    );
  });

  it.each(paths)(
    "keeps no-membership for a tenant that is neither held nor listed: %s",
    (path) => {
      expect(decideOn(path, elsewhere, "initech")).toStrictEqual(
        expected(path, "no-membership"),
      );
      expect(decideOn(path, disabled, "initech")).toStrictEqual(
        expected(path, "no-membership"),
      );
    },
  );

  it.each(paths)("keeps no-tenant when no tenant is requested: %s", (path) => {
    expect(decideOn(path, elsewhere, undefined)).toStrictEqual(
      expected(path, "no-tenant"),
    );
  });

  it.each(paths)("answers a rowless check the same way: %s", (path) => {
    expect(
      decideOn(path, elsewhere, "acme", permissions.project.read, undefined),
    ).toStrictEqual(expected(path, "suspended"));
  });

  it.each(paths)(
    "still grants a tenant the subject holds, whatever is suspended: %s",
    (path) => {
      const held = { id: "p2", orgId: "globex" };
      expect(
        decideOn(path, elsewhere, "globex", permissions.project.read, held),
      ).toStrictEqual(
        path === "can" || path === "snapshot-can" ? true : ["granted"],
      );
    },
  );

  it.each(paths)(
    "lets a matching deny answer deny in a suspended tenant: %s",
    (path) => {
      expect(
        decideOn(path, elsewhere, "acme", permissions.project.delete, {
          ...row,
          locked: true,
        }),
      ).toStrictEqual(expected(path, "deny"));
    },
  );

  it("grants a global permission to a principal suspended in the requested tenant", () => {
    for (const snapshot of [false, true]) {
      const live = getPermDockSync(policy, support, { tenant: "acme" });
      const permdock = snapshot
        ? fromSnapshot(parseSnapshot(JSON.stringify(live.snapshot())), {
            tenant: "acme",
          })
        : live;
      expect(permdock.can(permissions.platform.read)).toBe(true);
      expect(permdock.decide(permissions.platform.read).outcome).toBe(
        "granted",
      );
      expect(
        reasons(permdock.decide(permissions.platform.manage)),
      ).toStrictEqual(["suspended"]);
      // SAFETY: the row is a plain object the resource has no schema for.
      expect(
        reasons(permdock.decide(permissions.project.read, row as never)),
      ).toStrictEqual(["suspended"]);
    }
  });

  it("keeps anonymous for a caller with no principal", () => {
    expect(decideOn("decide", null, "acme")).toStrictEqual(["anonymous"]);
    expect(decideOn("snapshot", null, "acme")).toStrictEqual(["anonymous"]);
  });

  it("names the role whose membership is missing", () => {
    const permdock = getPermDockSync(policy, elsewhere, { tenant: "acme" });
    // SAFETY: the row is a plain object the resource has no schema for.
    const decision = permdock.decide(permissions.project.read, row as never);
    expect(decision.outcome === "denied" && decision.denials).toStrictEqual([
      { role: "member", reason: "suspended" },
    ]);
  });
});

describe("accessOutcome for a suspended tenant", () => {
  const outcomeOf = (user: Principal, tenant: string, data: unknown): string =>
    accessOutcome(
      getPermDockSync(policy, user, { tenant }).decide(
        permissions.project.delete,
        // SAFETY: the row is a plain object the resource has no schema for.
        data as never,
      ),
    );

  it("names the suspension", () => {
    expect(outcomeOf(elsewhere, "acme", row)).toBe("suspended");
    expect(outcomeOf(only, "acme", row)).toBe("suspended");
    expect(outcomeOf(disabled, "acme", row)).toBe("suspended");
  });

  it("keeps no-membership for an unlisted tenant", () => {
    expect(outcomeOf(elsewhere, "initech", row)).toBe("no-membership");
  });

  it("lets an explicit deny win over a suspension", () => {
    expect(outcomeOf(elsewhere, "acme", { ...row, locked: true })).toBe(
      "denied",
    );
    const decision: Decision = {
      outcome: "denied",
      denials: [
        { role: "member", reason: "suspended" },
        { role: null, reason: "deny" },
      ],
      alternatives: [],
    };
    expect(accessOutcome(decision)).toBe("denied");
  });

  it("names a suspension before a missing membership", () => {
    const decision: Decision = {
      outcome: "denied",
      denials: [
        { role: null, reason: "no-membership" },
        { role: "member", reason: "suspended" },
      ],
      alternatives: [],
    };
    expect(accessOutcome(decision)).toBe("suspended");
  });
});
