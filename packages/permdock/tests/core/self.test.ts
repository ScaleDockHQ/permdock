import { describe, expect, it } from "vitest";
import { z } from "zod";

import type { Decision } from "../../src/core/decision.ts";
import type { Permission } from "../../src/core/permission-types.ts";
import type { Principal } from "../../src/core/subject.ts";

import { principal } from "../../src/conditions/index.ts";
import { fromSnapshot } from "../../src/core/from-snapshot.ts";
import { allow } from "../../src/core/grant-builders.ts";
import { anyone } from "../../src/core/grantee.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { resource } from "../../src/core/permission-leaf.ts";
import { definePermissions } from "../../src/core/permissions.ts";
import { definePolicy } from "../../src/core/policy.ts";
import { selfRow } from "../../src/core/row-pair.ts";
import { parseSnapshot } from "../../src/core/snapshot.ts";
import { ada, locked, permissions, policy } from "../fixtures/self.ts";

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

function answer(
  path: Path,
  user: Principal | null,
  permission: Permission,
  data?: unknown,
  tenant?: string,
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

function granted(path: Path): readonly string[] | boolean {
  return path === "can" || path === "snapshot-can" ? true : ["granted"];
}

function denied(path: Path, reason: string): readonly string[] | boolean {
  return path === "can" || path === "snapshot-can" ? false : [reason];
}

describe("a resource with self: true", () => {
  it.each(paths)(
    "reads the principal as the row of a rowless check: %s",
    (path) => {
      expect(answer(path, ada, permissions.account.update)).toStrictEqual(
        granted(path),
      );
    },
  );

  it.each(paths)("keeps a rowless check rowless without self: %s", (path) => {
    expect(answer(path, ada, permissions.user.update)).toStrictEqual(
      denied(path, "condition"),
    );
  });

  it.each(paths)("decides a row the caller passes on that row: %s", (path) => {
    expect(
      answer(path, ada, permissions.account.update, { id: "u-other" }),
    ).toStrictEqual(denied(path, "condition"));
    expect(
      answer(path, ada, permissions.account.update, { id: "u-ada" }),
    ).toStrictEqual(granted(path));
  });

  it.each(paths)("has no row for an anonymous subject: %s", (path) => {
    const result = answer(path, null, permissions.account.read);
    expect(result).not.toStrictEqual(granted(path));
    expect(result).toStrictEqual(answer(path, null, permissions.user.read));
  });

  it.each(paths)("lets a deny that matches the principal win: %s", (path) => {
    expect(answer(path, locked, permissions.account.delete)).toStrictEqual(
      denied(path, "deny"),
    );
    expect(answer(path, ada, permissions.account.delete)).toStrictEqual(
      granted(path),
    );
  });

  it.each(paths)(
    "reads the id under the resource's id field and the active tenant under the scope's field: %s",
    (path) => {
      expect(
        answer(path, ada, permissions.profile.update, undefined, "acme"),
      ).toStrictEqual(granted(path));
      expect(
        answer(path, ada, permissions.profile.update, undefined, "acme"),
      ).toStrictEqual(
        answer(
          path,
          ada,
          permissions.profile.update,
          { userId: "u-ada", orgId: "acme" },
          "acme",
        ),
      );
    },
  );

  it.each(paths)(
    "answers no-membership in a tenant the principal does not hold: %s",
    (path) => {
      expect(
        answer(path, ada, permissions.profile.update, undefined, "globex"),
      ).toStrictEqual(denied(path, "no-membership"));
    },
  );

  it.each(paths)(
    "stays rowless on a partitioned resource without an active tenant: %s",
    (path) => {
      const user: Principal = {
        id: "u-two",
        memberships: [
          { scope: "tenant", id: "acme", roles: ["member"] },
          { scope: "tenant", id: "globex", roles: ["member"] },
        ],
      };
      const result = answer(path, user, permissions.profile.update);
      expect(
        typeof result === "boolean" ? result : [...new Set(result)],
      ).toStrictEqual(denied(path, "no-tenant"));
    },
  );

  it("does not validate the principal's row against the resource schema", () => {
    const own = definePermissions({
      account: resource(z.object({ id: z.string(), email: z.string() }), {
        self: true,
        actions: ["read"],
      }),
    });
    const strict = definePolicy(own, {
      validate: "always",
      subject: (user: Principal | null) => user,
      grants: [
        allow(own.account.read, { to: anyone(), where: { id: principal.id } }),
      ],
    });
    const permdock = getPermDockSync(strict, { id: "u1" });
    expect(permdock.can(own.account.read, undefined)).toBe(true);
    // SAFETY: a row that fails the schema is the case under test.
    const invalid = { id: "u1" } as never;
    expect(reasons(permdock.decide(own.account.read, invalid))).toStrictEqual([
      "validation",
    ]);
  });

  it("lists the resources in the snapshot", () => {
    const snapshot = getPermDockSync(policy, ada, {
      tenant: "acme",
    }).snapshot();
    expect(JSON.parse(JSON.stringify(snapshot)).self).toStrictEqual([
      "account",
      "profile",
    ]);
  });

  it("ignores a snapshot whose self is not a list", () => {
    const live = getPermDockSync(policy, ada, { tenant: "acme" });
    const wire = { ...JSON.parse(JSON.stringify(live.snapshot())), self: 1 };
    const client = fromSnapshot(parseSnapshot(JSON.stringify(wire)), {
      tenant: "acme",
    });
    expect(client.can(permissions.account.update, undefined)).toBe(false);
  });

  it("rejects a value other than true", () => {
    expect(() =>
      definePermissions({
        // SAFETY: an option value the type rejects is the case under test.
        account: resource({ self: "yes" as never, actions: ["read"] }),
      }),
    ).toThrow(/self/v);
  });
});

describe(selfRow, () => {
  it("holds the id under the id field", () => {
    expect(selfRow({ id: "u1" }, "userId", undefined)).toStrictEqual({
      userId: "u1",
    });
  });

  it("holds the active tenant under the tenant field", () => {
    expect(selfRow({ id: "u1", tenant: "acme" }, "id", "orgId")).toStrictEqual({
      id: "u1",
      orgId: "acme",
    });
  });

  it("is frozen", () => {
    expect(Object.isFrozen(selfRow({ id: "u1" }, "id", undefined))).toBe(true);
  });

  it("is undefined without a principal", () => {
    expect(selfRow(null, "id", undefined)).toBeUndefined();
    expect(selfRow(undefined, "id", undefined)).toBeUndefined();
  });

  it("is undefined on a partitioned resource without an active tenant", () => {
    expect(selfRow({ id: "u1" }, "id", "orgId")).toBeUndefined();
  });

  it("is undefined for a field name that reaches a prototype", () => {
    expect(selfRow({ id: "u1" }, "__proto__", undefined)).toBeUndefined();
    expect(
      selfRow({ id: "u1", tenant: "acme" }, "id", "constructor"),
    ).toBeUndefined();
  });

  it("keeps the id when both fields are the same", () => {
    expect(selfRow({ id: "u1", tenant: "acme" }, "id", "id")).toStrictEqual({
      id: "u1",
    });
  });
});
