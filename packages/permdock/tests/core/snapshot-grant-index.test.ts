import { describe, expect, it } from "vitest";

import { getPermDockSync } from "../../src/core/permdock.ts";
import { expandSnapshot } from "../../src/core/snapshot-compact.ts";
import {
  evaluateSnapshot,
  whereFromSnapshot,
} from "../../src/core/snapshot-evaluate.ts";
import { grantsOf } from "../../src/core/snapshot-index.ts";
import * as saas from "../fixtures/saas.ts";
import { parityCases } from "../support/parity-cases.ts";

describe("the grant index of an expanded snapshot", () => {
  it.each(parityCases())(
    "decides and compiles as a scan of the grants does: $name",
    ({ build, permissions, rows }) => {
      const server = build();
      const indexed = expandSnapshot(server.snapshot({ tenants: "all" }));
      // A spread copy carries no index, so the evaluator scans its grants.
      const scanned = { ...indexed };
      const now = { epochMilliseconds: Date.UTC(2026, 0, 1) };
      for (const permission of permissions) {
        expect(grantsOf(indexed, permission.key)).toStrictEqual(
          indexed.grants.filter((grant) => grant.permission === permission.key),
        );
        for (const row of rows) {
          for (const explain of [false, true]) {
            const options = { now, explain };
            expect(
              evaluateSnapshot(
                indexed,
                server.subject,
                permission,
                row,
                undefined,
                options,
              ),
            ).toStrictEqual(
              evaluateSnapshot(
                scanned,
                server.subject,
                permission,
                row,
                undefined,
                options,
              ),
            );
          }
        }
        expect(
          whereFromSnapshot(indexed, server.subject, permission),
        ).toStrictEqual(whereFromSnapshot(scanned, server.subject, permission));
      }
    },
  );

  it("reads the grants of a copy, not the index of its source", () => {
    const server = getPermDockSync(saas.policy, saas.alice, { tenant: "acme" });
    const indexed = expandSnapshot(server.snapshot());
    const key = saas.permissions.project.read.key;
    expect(grantsOf(indexed, key)).toHaveLength(1);
    expect(grantsOf({ ...indexed, grants: [] }, key)).toStrictEqual([]);
  });
});
