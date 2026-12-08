import { describe, expect, it } from "vitest";

import type { PermDock, SnapshotOptions } from "../../src/core/permdock.ts";
import type { Permission } from "../../src/core/permission-types.ts";
import type { Snapshot } from "../../src/core/snapshot-types.ts";

import {
  delegationAllows,
  filterIds,
  permittedIds,
  permittedScopeIds,
} from "../../src/core/may-use.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { listPermissions } from "../../src/core/permission-registry.ts";
import {
  allow,
  definePermissions,
  definePolicy,
  deny,
  resource,
  role,
} from "../../src/index.ts";
import * as scale from "../bench/scale-matrix.ts";
import * as named from "../fixtures/named-scopes.ts";
import { parityCases } from "../support/parity-cases.ts";

type ListingCase = {
  readonly name: string;
  readonly build: () => PermDock;
  readonly permissions: readonly Permission[];
};

const tree = definePermissions({
  team: resource({
    id: "id",
    actions: ["read", "export"],
    relations: { self: { field: "id", memberOf: "group" } },
  }),
  note: resource({
    id: "id",
    actions: ["read"],
    relations: { team: { field: "team_id", memberOf: "group" } },
  }),
});

const notes = definePolicy(tree, {
  scopes: { group: { key: "team_id" } },
  roles: [
    role(
      "reader",
      [
        allow(tree.note.read, { fields: ["title"] }),
        deny(tree.note.read, { where: { secret: true } }),
        allow(tree.team.read),
      ],
      { on: "group" },
    ),
    role(
      "timed",
      [
        allow(tree.note.read, { validUntil: "2100-01-01T00:00:00Z" }),
        allow(tree.team.read, { validUntil: "2000-01-01T00:00:00Z" }),
      ],
      { on: "group" },
    ),
    role("blocked", [allow(tree.note.read), deny(tree.note.read)], {
      on: "group",
    }),
    role("exporter", [allow(tree.team.export, { requires: tree.note.read })], {
      on: "group",
    }),
  ],
  // SAFETY: the cases pass a full Subject, so the mapper never runs.
  subject: (user: unknown) => user as never,
});

const contact = {
  principal: {
    id: "c1",
    memberships: [
      {
        scope: "customer",
        id: "A",
        within: { organization: "T" },
        roles: ["contact"],
        via: "contact",
      },
      {
        scope: "customer",
        id: "B",
        within: { organization: "U" },
        roles: ["contact"],
        via: "contact",
      },
      {
        scope: "customer",
        id: "C",
        within: { organization: "T" },
        roles: ["contact"],
        via: "contact",
        expiresAt: 1,
      },
    ],
  },
  context: {},
};

const cases: readonly ListingCase[] = [
  ...parityCases(),
  {
    name: "12 memberships of 5 roles",
    build: () =>
      getPermDockSync(scale.policy, scale.userFor(12, 5, 0), {
        tenant: scale.tenantId(0),
      }),
    permissions: [
      scale.permissions.item.read,
      scale.permissions.workspace.read,
      ...scale.toolPermissions().slice(0, 1),
    ],
  },
  {
    name: "a contact with an expired membership",
    build: () => getPermDockSync(named.policy, contact),
    permissions: listPermissions(named.policy.permissions),
  },
  {
    name: "a contact acting through an agent with a delegation",
    build: () =>
      getPermDockSync(named.policy, {
        ...contact,
        actor: { id: "bot", kind: "agent" },
        delegation: { scopes: ["quote:read"] },
      }),
    permissions: listPermissions(named.policy.permissions),
  },
  {
    name: "fields, validity, a conditioned deny and a required key",
    build: () =>
      getPermDockSync(notes, {
        principal: {
          id: "u1",
          memberships: [
            { scope: "group", id: "t1", roles: ["reader", "exporter"] },
            { scope: "group", id: "t2", roles: ["timed", "exporter"] },
            { scope: "group", id: "t3", roles: ["blocked", "exporter"] },
            { scope: "group", id: "t4", roles: ["reader"], expiresAt: 1 },
          ],
        },
        context: {},
      }),
    permissions: listPermissions(tree),
  },
];

/**
 * A spread copy drops the instance's own view, so a listing on it reads
 * `snapshot()`. Each wire snapshot is built once: a listing asks for the same
 * two, and building one per listing takes seconds on a large policy.
 */
function wireCopy(base: PermDock): PermDock {
  const built = new Map<string, Snapshot | Promise<string>>();
  const snapshot = (options?: SnapshotOptions): Snapshot | Promise<string> => {
    const key = JSON.stringify(options ?? {});
    const held = built.get(key) ?? base.snapshot(options);
    built.set(key, held);
    return held;
  };
  // SAFETY: the listings pass no signer, so every call takes the Snapshot overload.
  return { ...base, snapshot: snapshot as PermDock["snapshot"] };
}

describe("listings on a server instance", () => {
  it.each(cases)(
    "list what the instance snapshot of every tenant lists: $name",
    ({ build, permissions }) => {
      const base = build();
      const copy = wireCopy(base);
      const scopes = [
        ...(base.snapshot({ tenants: "all" }).scopes ?? []).map(
          (scope) => scope.name,
        ),
        "no-such-scope",
      ];
      const tenants = [
        undefined,
        ...new Set(
          base
            .memberships()
            .flatMap((membership) =>
              membership.id === undefined ? [] : [membership.id],
            )
            .slice(0, 1),
        ),
        ...Object.values(base.memberships()[0]?.within ?? {}),
      ];
      const ids = [
        ...new Set(
          base
            .memberships()
            .flatMap((membership) =>
              membership.id === undefined ? [] : [membership.id],
            ),
        ),
        "no-such-id",
      ];
      // The snapshot path builds a snapshot per listing, so a large policy is sampled.
      const step = Math.ceil(permissions.length / 12);
      const asked = permissions.filter((_, index) => index % step === 0);
      for (const permission of asked) {
        expect(delegationAllows(base, permission)).toBe(
          delegationAllows(copy, permission),
        );
        expect(filterIds(base, permission, ids)).toStrictEqual(
          filterIds(copy, permission, ids),
        );
        for (const conditioned of [undefined, true]) {
          for (const tenant of tenants) {
            const query = {
              ...(conditioned === undefined ? {} : { conditioned }),
              ...(tenant === undefined ? {} : { tenant }),
            };
            expect(permittedScopeIds(base, permission, query)).toStrictEqual(
              permittedScopeIds(copy, permission, query),
            );
            for (const scope of scopes) {
              const options = {
                ...(conditioned === undefined ? {} : { conditioned }),
                ...(tenant === undefined ? {} : { within: tenant }),
              };
              expect(
                permittedIds(base, permission, scope, options),
              ).toStrictEqual(permittedIds(copy, permission, scope, options));
              expect(
                permittedScopeIds(base, permission, { ...query, scope }),
              ).toStrictEqual(
                permittedScopeIds(copy, permission, { ...query, scope }),
              );
            }
          }
        }
      }
    },
  );

  it("lists ids for the fixture policies, so the comparison is not of empty lists", () => {
    const base = getPermDockSync(notes, {
      principal: {
        id: "u1",
        memberships: [
          { scope: "group", id: "t1", roles: ["reader", "exporter"] },
          { scope: "group", id: "t2", roles: ["timed", "exporter"] },
        ],
      },
      context: {},
    });
    expect(permittedIds(base, tree.team.read, "group")).toStrictEqual(["t1"]);
    expect(filterIds(base, tree.team.read, ["t2", "t1", "t1"])).toStrictEqual([
      "t1",
    ]);
    expect(
      permittedIds(base, tree.team.export, "group", { conditioned: true }),
    ).toStrictEqual(["t1", "t2"]);
  });
});
