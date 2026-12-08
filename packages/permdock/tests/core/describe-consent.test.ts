import { describe, expect, it } from "vitest";

import type { Delegation } from "../../src/index.ts";

import { describeConsent } from "../../src/core/describe-consent.ts";
import {
  allow,
  defineOperations,
  definePermissions,
  definePolicy,
  fromSnapshot,
  getPermDockSync,
  resource,
  role,
} from "../../src/index.ts";

const permissions = definePermissions(
  {
    invoice: resource({
      actions: {
        read: { title: "Read invoices", description: "Amounts and customers." },
        update: {},
        delete: { destructive: true },
        export: { readOnly: true },
      },
      collection: ["list"],
      meta: { title: "Invoices", description: "What you bill." },
    }),
    organization: resource({
      actions: { read: {}, transferOwnership: { interactiveOnly: true } },
    }),
    report: resource({ actions: ["read"] }),
  },
  { renamed: { "bill.read": "invoice.read" } },
);

const { invoice, organization, report } = permissions;

const policy = definePolicy(
  { permissions },
  {
    subject: (user: { id: string }) => user,
    roles: [
      role("owner", [
        allow([invoice.read, invoice.update, invoice.delete, invoice.export]),
        allow([invoice.list, organization.read, report.read]),
        allow(organization.transferOwnership),
      ]),
    ],
    oauthScopes: {
      "billing:read": [invoice.read, invoice.list],
      everything: [permissions],
    },
  },
);

const operations = defineOperations(permissions, {
  "invoices.void": {
    permission: invoice.delete,
    meta: {
      title: "Void an invoice",
      description: "Marks the invoice void.",
      risk: "high",
      effects: ["delete"],
      reversible: false,
    },
  },
  "invoices.get": { permission: invoice.read },
  "reports.get": { permission: report.read },
});

const permdock = getPermDockSync(policy, { id: "u_1" });

function summary(
  delegation: Delegation,
  options?: { operations: typeof operations },
) {
  const described = describeConsent(permdock, delegation, options);
  return {
    groups: described.groups.map((group) => [
      group.resource,
      group.entries.map((entry) =>
        entry.ids === undefined
          ? entry.permission.key
          : `${entry.permission.key}#${entry.ids.join(",")}`,
      ),
    ]),
    unknown: described.unknown,
  };
}

describe(describeConsent, () => {
  it("groups the permissions a delegation covers by resource, with their titles", () => {
    const described = describeConsent(permdock, {
      scopes: ["invoice:read", "invoice:delete", "report:read"],
    });
    expect(described).toStrictEqual({
      groups: [
        {
          resource: "invoice",
          title: "Invoices",
          description: "What you bill.",
          entries: [
            {
              permission: invoice.read,
              title: "Read invoices",
              description: "Amounts and customers.",
              readOnly: true,
              destructive: false,
              operations: [],
            },
            {
              permission: invoice.delete,
              title: "delete",
              readOnly: false,
              destructive: true,
              operations: [],
            },
          ],
        },
        {
          resource: "report",
          title: "report",
          entries: [
            {
              permission: report.read,
              title: "read",
              readOnly: true,
              destructive: false,
              operations: [],
            },
          ],
        },
      ],
      unknown: [],
    });
    expect(Object.isFrozen(described)).toBe(true);
    expect(Object.isFrozen(described.groups[0]?.entries[0])).toBe(true);
  });

  it("reads a coarse scope and a scope a permission was renamed from", () => {
    expect(summary({ scopes: ["billing:read"] })).toStrictEqual({
      groups: [["invoice", ["invoice.read", "invoice.list"]]],
      unknown: [],
    });
    expect(summary({ scopes: ["bill:read"] })).toStrictEqual({
      groups: [["invoice", ["invoice.read"]]],
      unknown: [],
    });
  });

  it("never lists an interactiveOnly permission", () => {
    expect(
      summary({ scopes: ["everything", "organization:transferOwnership"] }),
    ).toStrictEqual({
      groups: [
        [
          "invoice",
          [
            "invoice.read",
            "invoice.update",
            "invoice.delete",
            "invoice.export",
            "invoice.list",
          ],
        ],
        ["organization", ["organization.read"]],
        ["report", ["report.read"]],
      ],
      unknown: ["organization:transferOwnership"],
    });
    expect(
      summary({ authorizationDetails: [{ type: "organization" }] }),
    ).toStrictEqual({
      groups: [["organization", ["organization.read"]]],
      unknown: [],
    });
  });

  it("names the instances an authorization detail or a GNAP access entry is narrowed to", () => {
    expect(
      summary({
        authorizationDetails: [
          { type: "invoice", actions: ["read"], identifier: "inv_1" },
          { type: "invoice", actions: ["read", "update"], identifier: "inv_2" },
          { type: "invoice", actions: ["read"], identifier: "inv_1" },
        ],
      }),
    ).toStrictEqual({
      groups: [
        ["invoice", ["invoice.read#inv_1,inv_2", "invoice.update#inv_2"]],
      ],
      unknown: [],
    });
    expect(
      summary({
        access: [
          "report:read",
          {
            type: "https://api.example/invoice",
            actions: ["delete"],
            identifier: "inv_9",
          },
        ],
      }),
    ).toStrictEqual({
      groups: [
        ["invoice", ["invoice.delete#inv_9"]],
        ["report", ["report.read"]],
      ],
      unknown: [],
    });
  });

  it("drops the instance list when the delegation also covers every instance", () => {
    expect(
      summary({
        scopes: ["invoice:read"],
        authorizationDetails: [
          { type: "invoice", actions: ["read"], identifier: "inv_1" },
        ],
      }),
    ).toStrictEqual({ groups: [["invoice", ["invoice.read"]]], unknown: [] });
  });

  it("lists what reaches no permission as unknown", () => {
    expect(
      summary({
        scopes: ["invoice:read", "ledger:read", "invoice:read"],
        authorizationDetails: [
          { type: "ledger" },
          { type: "invoice", actions: ["archive"] },
          // SAFETY: fields of the wrong type, as a client request can carry them.
          { type: "invoice", actions: "read" as never },
          { type: "invoice", identifier: 7 },
        ],
        access: [
          "ledger:write",
          { type: "ledger", actions: ["read"] },
          { actions: ["read"] },
        ],
      }),
    ).toStrictEqual({
      groups: [["invoice", ["invoice.read"]]],
      unknown: ["ledger:read", "ledger", "invoice", "ledger:write"],
    });
  });

  it("adds the operations that run on each permission", () => {
    const described = describeConsent(
      permdock,
      { scopes: ["invoice:read", "invoice:delete"] },
      { operations },
    );
    expect(
      described.groups[0]?.entries.map((entry) => entry.operations),
    ).toStrictEqual([
      [{ name: "invoices.get" }],
      [
        {
          name: "invoices.void",
          title: "Void an invoice",
          description: "Marks the invoice void.",
          risk: "high",
          effects: ["delete"],
          reversible: false,
        },
      ],
    ]);
  });

  it("describes nothing for a delegation that names nothing or is malformed", () => {
    const nothing = { groups: [], unknown: [] };
    for (const delegation of [
      {},
      { scopes: [] },
      { chain: ["a"] },
      undefined,
      null,
      "invoice:read",
      [],
      { scopes: "invoice:read" },
      { scopes: [7, null, {}] },
      { authorizationDetails: [null, "invoice", { type: 7 }] },
      { access: [7, null, []] },
    ]) {
      expect(
        describeConsent(
          permdock,
          // SAFETY: what an authorization request can carry in place of a delegation.
          delegation as unknown as Delegation,
        ),
      ).toStrictEqual(nothing);
    }
  });

  it("ignores operations that are not a map of operations", () => {
    expect(
      summary(
        { scopes: ["invoice:read"] },
        // SAFETY: a JavaScript caller's mistake.
        { operations: [null, { permission: "invoice.read" }] as never },
      ),
    ).toStrictEqual({ groups: [["invoice", ["invoice.read"]]], unknown: [] });
  });

  it("describes nothing on an instance built from a snapshot", () => {
    expect(
      describeConsent(fromSnapshot(permdock.snapshot()), {
        scopes: ["invoice:read"],
      }),
    ).toStrictEqual({ groups: [], unknown: [] });
  });
});
