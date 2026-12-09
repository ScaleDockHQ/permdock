import { describe, expect, it } from "vitest";

import type { CatalogDiff } from "../../src/cli/diff/diff.ts";
import type {
  CatalogDelegation,
  CatalogDocument,
  CatalogGrant,
} from "../../src/cli/types.ts";

import { diffCatalogs } from "../../src/cli/diff/diff.ts";

function catalog(
  overrides: Partial<CatalogDocument> & {
    readonly grants: readonly CatalogGrant[];
  },
): CatalogDocument {
  return {
    $schema: "https://permdock.com/schemas/catalog-v2.json",
    version: 2,
    generatedAt: "2026-01-01T00:00:00.000Z",
    generator: "test",
    resources: {},
    permissions: [
      {
        key: "post.read",
        scope: "post:read",
        resource: "post",
        action: "read",
        arity: "instance",
        meta: {},
        usages: [],
        rowConditions: false,
      },
    ],
    roles: [{ key: "member" }],
    ...overrides,
  };
}

function grant(overrides: Partial<CatalogGrant>): CatalogGrant {
  return {
    permission: "post.read",
    effect: "allow",
    role: "member",
    to: { role: "member" },
    scope: "global",
    ...overrides,
  };
}

function compare(
  before: readonly CatalogGrant[],
  after: readonly CatalogGrant[],
  extra: {
    readonly a?: Partial<CatalogDocument>;
    readonly b?: Partial<CatalogDocument>;
  } = {},
): CatalogDiff {
  return diffCatalogs(
    {
      source: "a.json",
      catalog: catalog({ grants: before, ...extra.a }),
      policy: undefined,
    },
    {
      source: "b.json",
      catalog: catalog({ grants: after, ...extra.b }),
      policy: undefined,
    },
  );
}

function changesOf(diff: CatalogDiff): readonly string[] {
  return diff.grants?.changed.flatMap((change) => change.changes) ?? [];
}

function kinds(diff: CatalogDiff): readonly string[] {
  return diff.breaking.map((change) => change.kind);
}

const open = grant({});
const eq = { field: "status", op: "eq", value: "draft" };
const neq = { field: "status", op: "eq", value: "published" };

describe("grant change descriptions", () => {
  it("names a where, check, approval or limit that was added, removed or changed", () => {
    const conditioned = grant({
      where: eq,
      check: eq,
      approval: "human",
      limit: { count: 1, per: 86_400 },
    });
    const other = grant({
      where: neq,
      check: neq,
      approval: { by: { role: "admin" } },
      limit: { count: 2, per: 86_400 },
    });
    expect(changesOf(compare([open], [conditioned]))).toStrictEqual([
      "where added",
      "check added",
      "approval added",
      "limit added",
    ]);
    expect(kinds(compare([open], [conditioned]))).toStrictEqual([
      "allow-narrowed",
    ]);
    expect(changesOf(compare([conditioned], [open]))).toStrictEqual([
      "where removed",
      "check removed",
      "approval removed",
      "limit removed",
    ]);
    expect(kinds(compare([conditioned], [open]))).toStrictEqual([]);
    expect(changesOf(compare([conditioned], [other]))).toStrictEqual([
      "where changed",
      "check changed",
      "approval changed",
      "limit changed",
    ]);
  });

  it("tells a narrowed field list from a widened one", () => {
    const two = grant({ fields: ["title", "body"] });
    const one = grant({ fields: ["title"] });
    expect(changesOf(compare([open], [one]))).toStrictEqual([
      "fields narrowed",
    ]);
    expect(changesOf(compare([one], [open]))).toStrictEqual(["fields widened"]);
    expect(changesOf(compare([two], [one]))).toStrictEqual(["fields narrowed"]);
    expect(changesOf(compare([one], [two]))).toStrictEqual(["fields widened"]);
  });

  it("tells a narrowed validity window from a widened one", () => {
    const later = grant({ validity: { from: "2026-01-03T00:00:00Z" } });
    const earlier = grant({ validity: { from: "2026-01-02T00:00:00Z" } });
    const shorter = grant({
      validity: { from: "2026-01-02T00:00:00Z", until: "2026-01-09T00:00:00Z" },
    });
    expect(changesOf(compare([open], [later]))).toStrictEqual([
      "validity narrowed",
    ]);
    expect(changesOf(compare([later], [open]))).toStrictEqual([
      "validity widened",
    ]);
    expect(changesOf(compare([later], [earlier]))).toStrictEqual([
      "validity widened",
    ]);
    expect(changesOf(compare([earlier], [later]))).toStrictEqual([
      "validity narrowed",
    ]);
    expect(changesOf(compare([earlier], [shorter]))).toStrictEqual([
      "validity narrowed",
    ]);
    expect(changesOf(compare([later], [shorter]))).toStrictEqual([
      "validity narrowed",
    ]);
  });

  it("reports purpose, name and portability changes", () => {
    const named = grant({
      name: "readers",
      purpose: ["support"],
      portable: false,
    });
    const renamed = grant({ name: "viewers", purpose: ["billing"] });
    expect(changesOf(compare([named], [renamed]))).toStrictEqual([
      "purpose changed",
      "name changed",
      "portable",
    ]);
    expect(changesOf(compare([renamed], [named]))).toStrictEqual([
      "purpose changed",
      "name changed",
      "portable: false",
    ]);
    expect(kinds(compare([renamed], [named]))).toStrictEqual([
      "allow-narrowed",
    ]);
    expect(kinds(compare([named], [renamed]))).toStrictEqual([
      "allow-narrowed",
    ]);
  });

  it("describes top-level, scoped and resource grants and a changed deny", () => {
    const top = grant({ role: null, to: { authenticated: true } });
    const scoped = grant({ scope: "tenant" });
    const onResource = grant({ scope: { resource: "post" } });
    const diff = compare([top, scoped, onResource], []);
    expect(diff.breaking.map((change) => change.detail)).toStrictEqual([
      "allow post.read (top-level) removed",
      "allow post.read (role member in tenant) removed",
      "allow post.read (role member on post) removed",
    ]);
    const deny = grant({ effect: "deny", where: eq });
    const looser = grant({ effect: "deny" });
    expect(compare([deny], [looser]).breaking).toStrictEqual([
      {
        kind: "deny-changed",
        permission: "post.read",
        role: "member",
        detail: "deny post.read (role member): where removed",
      },
    ]);
    expect(kinds(compare([deny], []))).toStrictEqual([]);
  });

  it("does not list an allow removed with its role or permission", () => {
    const diff = compare([open], [], { b: { roles: [], permissions: [] } });
    expect(kinds(diff)).toStrictEqual(["permission-removed", "role-removed"]);
    const scoped = compare([grant({ scope: "tenant" })], [], {
      a: { scopes: [{ name: "tenant", key: "tenantId" }] },
    });
    expect(kinds(scoped)).toStrictEqual(["scope-removed", "allow-removed"]);
  });

  it("skips the grants and delegations sections without both grant lists", () => {
    const a = catalog({ grants: [open] });
    const { grants: _grants, ...withoutGrants } = a;
    const diff = diffCatalogs(
      { source: "a.json", catalog: a, policy: undefined },
      { source: "b.json", catalog: withoutGrants, policy: undefined },
    );
    expect(diff.grants).toBeUndefined();
    expect(diff.delegations).toBeUndefined();
    expect(diff.a).toStrictEqual({ source: "a.json" });
  });
});

describe("operation findings", () => {
  const refund = {
    key: "post.read",
    scope: "post:read",
    resource: "post",
    action: "read",
    arity: "instance" as const,
    meta: {},
    usages: [],
    rowConditions: false,
  };

  it("lists a raised risk and a removed approval without marking them breaking", () => {
    const diff = compare([], [], {
      a: {
        permissions: [{ ...refund, approvals: ["human"] }],
        operations: [
          { name: "readPost", permission: "post.read", meta: { risk: "low" } },
        ],
      },
      b: {
        permissions: [refund],
        operations: [
          { name: "readPost", permission: "post.read", meta: { risk: "high" } },
        ],
      },
    });
    expect(diff.operations).toStrictEqual([
      {
        code: "operation-risk-raised",
        operation: "readPost",
        permission: "post.read",
        previous: "low",
        risk: "high",
      },
      {
        code: "operation-approval-removed",
        operation: "readPost",
        permission: "post.read",
      },
    ]);
    expect(diff.breaking).toStrictEqual([]);
    expect(compare([], []).operations).toStrictEqual([]);
  });
});

describe("delegation change descriptions", () => {
  const toKind: CatalogDelegation = {
    from: { role: "member" },
    to: { kind: "eve" },
    permissions: ["post.read", "post.update"],
  };
  const toOne: CatalogDelegation = {
    ...toKind,
    to: { kind: "eve", id: "agent-1" },
    validity: { until: "2026-01-09T00:00:00Z" },
  };

  it("names the actor and lists gained keys and a widened window as safe", () => {
    const wider: CatalogDelegation = {
      ...toOne,
      permissions: ["post.read", "post.update", "post.delete"],
      validity: {},
    };
    const diff = compare([open], [open], {
      a: { delegations: [toOne] },
      b: { delegations: [wider] },
    });
    expect(diff.delegations?.changed[0]?.changes).toStrictEqual([
      "permissions added: post.delete",
      "validity widened",
    ]);
    expect(diff.breaking).toStrictEqual([]);
    const removed = compare([open], [open], { a: { delegations: [toOne] } });
    expect(removed.breaking[0]?.detail).toBe(
      'delegation {"role":"member"} → eve agent-1 (post.read, post.update) removed',
    );
  });

  it("keeps an unchanged delegation out of every list", () => {
    const diff = compare([open], [open], {
      a: { delegations: [toKind] },
      b: { delegations: [toKind] },
    });
    expect(diff.delegations).toStrictEqual({
      added: [],
      removed: [],
      changed: [],
    });
  });
});

describe("clock conditions", () => {
  const window = (duration: string) =>
    grant({
      where: {
        op: "gt",
        field: "startsAt",
        value: { clock: "after", duration },
      },
      clock: true,
    });

  it("reports a changed duration as a where change", () => {
    const diff = compare([window("PT24H")], [window("PT12H")]);
    expect(changesOf(diff)).toStrictEqual(["where changed"]);
    expect(
      changesOf(compare([window("PT24H")], [window("PT24H")])),
    ).toStrictEqual([]);
  });
});
