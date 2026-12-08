import type { PermDock } from "../../src/core/permdock.ts";
import type { Permission } from "../../src/core/permission-types.ts";

import { memoryCustomRoleSource } from "../../src/core/memory-sources.ts";
import { getPermDockSync } from "../../src/core/permdock.ts";
import { listPermissions } from "../../src/core/permission-registry.ts";
import * as large from "../fixtures/large-policy.ts";
import * as named from "../fixtures/named-scopes.ts";
import * as saas from "../fixtures/saas.ts";
import * as self from "../fixtures/self.ts";

/** One subject of one policy, with the rows a parity test asks about. */
export type ParityCase = {
  readonly name: string;
  /** A new server instance on every call. */
  readonly build: () => PermDock;
  readonly permissions: readonly Permission[];
  /** Rows to decide; `undefined` asks without a row. */
  readonly rows: readonly unknown[];
};

const saasRows: readonly unknown[] = [
  undefined,
  saas.ownProject,
  saas.otherProject,
  { ...saas.ownProject, id: "p3", archived: true },
  { ...saas.ownProject, id: "p4", orgId: "globex" },
];

const namedRows: readonly unknown[] = [
  undefined,
  ...named.documents,
  ...named.assets,
];

/**
 * Subjects of the SaaS, named-scopes, self and large-policy fixtures: roles on
 * a tenant, a conditioned allow, a deny, a plan grantee, nested scopes, custom
 * roles, global roles, a suspended tenant, a disabled membership, an anonymous
 * subject and `self` resources.
 */
export function parityCases(): readonly ParityCase[] {
  const saasPermissions = listPermissions(saas.policy.permissions);
  const namedPermissions = listPermissions(named.policy.permissions);
  const largePermissions = listPermissions(large.policy.permissions);
  return [
    ...(
      [
        ["alice at acme", saas.alice, "acme"],
        ["alice at globex", saas.alice, "globex"],
        ["bob at acme", saas.bob, "acme"],
        ["bob at a tenant he does not hold", saas.bob, "globex"],
        ["bob at a suspended tenant", saas.suspended, "globex"],
        [
          "bob at a tenant his membership is disabled in",
          saas.disabled,
          "globex",
        ],
        ["carol at her only tenant, suspended", saas.carol, "acme"],
      ] as const
    ).map(([name, user, tenant]): ParityCase => ({
      name: `saas, ${name}`,
      build: () => getPermDockSync(saas.policy, user, { tenant }),
      permissions: saasPermissions,
      rows: saasRows,
    })),
    {
      name: "saas, anonymous",
      build: () => getPermDockSync(saas.policy, null),
      permissions: saasPermissions,
      rows: saasRows,
    },
    ...Object.entries(named.personas).map(([name, principal]): ParityCase => ({
      name: `named scopes, ${name}`,
      build: () =>
        getPermDockSync(named.policy, principal, {
          customRoles: memoryCustomRoleSource(named.customRoles),
        }),
      permissions: namedPermissions,
      rows: namedRows,
    })),
    ...(
      [
        ["ada at acme", self.ada, "acme"],
        ["ada at a tenant she does not hold", self.ada, "globex"],
        ["ada with no active tenant", self.ada, undefined],
        ["a principal a deny matches", self.locked, "acme"],
        ["anonymous", null, undefined],
      ] as const
    ).map(([name, user, tenant]): ParityCase => ({
      name: `self, ${name}`,
      build: () =>
        getPermDockSync(
          self.policy,
          user,
          tenant === undefined ? {} : { tenant },
        ),
      permissions: listPermissions(self.policy.permissions),
      rows: self.rows,
    })),
    {
      name: "large policy, admin in one tenant and viewer in nine",
      build: () => getPermDockSync(large.policy, large.mixed()),
      permissions: largePermissions,
      rows: [undefined, ...large.rowsFor("o0", "u-mixed")],
    },
  ];
}
