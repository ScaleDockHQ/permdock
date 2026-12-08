import { describe, expect, it } from "vitest";

import { indexCustomRoles } from "../../src/core/custom-roles.ts";
import { internalsOf } from "../../src/core/internals.ts";
import { collectSnapshotGrants } from "../../src/core/snapshot-grants.ts";
import { parityCases } from "../support/parity-cases.ts";

const now = Date.UTC(2026, 0, 1) / 1000;

describe("collectSnapshotGrants for one permission key", () => {
  it.each(parityCases())(
    "returns the items the full list holds for the key, in order: $name",
    ({ build, permissions }) => {
      const internals = internalsOf(build());
      if (internals === undefined) {
        throw new Error("a server instance carries its internals");
      }
      const { policy, subject, env } = internals;
      const lookup = indexCustomRoles(policy, env.customRoles);
      const customGrants = lookup.grants;
      for (const mode of ["held", "not-entitled"] as const) {
        const all = collectSnapshotGrants(
          policy,
          subject,
          env.customRoles,
          now,
          customGrants,
          mode,
        );
        for (const permission of permissions) {
          expect(
            collectSnapshotGrants(
              policy,
              subject,
              env.customRoles,
              now,
              customGrants,
              mode,
              { key: permission.key, lookup },
            ),
          ).toStrictEqual(
            all.filter((item) => item.grant.permission.key === permission.key),
          );
        }
      }
    },
  );

  it.each(parityCases())(
    "gives where() the filter of a new instance on every call: $name",
    ({ build, permissions }) => {
      const used = build();
      for (const permission of permissions) {
        const first = used.where(permission);
        expect(used.where(permission)).toStrictEqual(first);
        expect(build().where(permission)).toStrictEqual(first);
      }
    },
  );
});
