import { describe, expect, it } from "vitest";

import {
  PolicyError,
  applyMetadataPolicy,
  resolveMetadataPolicy,
} from "../../src/pdp/metadata-policy.ts";

type Json = Readonly<Record<string, unknown>>;

const statement = (operators: unknown): Json => ({
  metadata_policy: { t: { p: operators } },
});
const run = (input: Json, ...policies: readonly unknown[]): Json =>
  applyMetadataPolicy(
    resolveMetadataPolicy(policies.map(statement)),
    "t",
    input,
  );

describe(resolveMetadataPolicy, () => {
  it.each<[string, readonly unknown[]]>([
    ["add with one_of", [{ add: ["a"], one_of: ["a"] }]],
    ["one_of with subset_of", [{ one_of: ["a"], subset_of: ["a"] }]],
    ["one_of with superset_of", [{ one_of: ["a"], superset_of: ["a"] }]],
    ["an empty one_of", [{ one_of: [] }]],
    ["add outside subset_of", [{ add: ["b"], subset_of: ["a"] }]],
    [
      "superset_of outside subset_of",
      [{ superset_of: ["b"], subset_of: ["a"] }],
    ],
    ["value without an add value", [{ value: ["a"], add: ["b"] }]],
    ["value outside one_of", [{ value: "a", one_of: ["b"] }]],
    ["value outside subset_of", [{ value: ["a"], subset_of: ["b"] }]],
    ["value below superset_of", [{ value: ["a"], superset_of: ["b"] }]],
    ["null with essential", [{ value: null, essential: true }]],
    ["null with default", [{ value: null, default: "a" }]],
    ["a null default", [{ default: null }]],
    ["essential that is no boolean", [{ essential: "yes" }]],
    ["an operator that is no list", [{ subset_of: "a" }]],
    ["a policy that is no object", ["a"]],
    ["two values", [{ value: "a" }, { value: "b" }]],
    ["two defaults", [{ default: "a" }, { default: "b" }]],
    ["one_of without overlap", [{ one_of: ["a"] }, { one_of: ["b"] }]],
    ["a merge that cannot be combined", [{ one_of: ["a"] }, { add: ["a"] }]],
    [
      "a merge that contradicts",
      [{ subset_of: ["a"] }, { superset_of: ["b"] }],
    ],
  ])("refuses %s", (_name, policies) => {
    expect(() => run({}, ...policies)).toThrow(PolicyError);
  });

  it.each([[[]], ["x"], [["x"]], [[1]]])(
    "refuses the critical operators %j",
    (listed) => {
      expect(() =>
        resolveMetadataPolicy([{ metadata_policy_crit: listed }]),
      ).toThrow(PolicyError);
    },
  );

  it("refuses a metadata_policy that is no object", () => {
    for (const policy of ["a", { t: "a" }]) {
      expect(() =>
        resolveMetadataPolicy([{ metadata_policy: policy }]),
      ).toThrow(PolicyError);
    }
  });

  it("ignores an operator it does not know and nobody calls critical", () => {
    expect(run({ p: "a" }, { intersects: ["b"] })).toStrictEqual({ p: "a" });
  });
});

describe(applyMetadataPolicy, () => {
  it.each<[string, Json, unknown]>([
    ["a missing essential value", {}, { essential: true }],
    ["a value that is not one_of", { p: "c" }, { one_of: ["a", "b"] }],
    ["a value without the superset", { p: ["a"] }, { superset_of: ["a", "b"] }],
    ["add to a string", { p: "a" }, { add: ["b"] }],
    ["subset_of a string", { p: "a" }, { subset_of: ["a"] }],
    ["superset_of a string", { p: "a" }, { superset_of: ["a"] }],
  ])("refuses %s", (_name, input, policy) => {
    expect(() => run(input, policy)).toThrow(PolicyError);
  });

  // Table 1 of section 6.1.3.1.8, then one row per operator.
  it.each<[Json, readonly unknown[], Json]>([
    [
      { p: ["a", "e"] },
      [{ essential: true, subset_of: ["a", "b", "c"] }],
      { p: ["a"] },
    ],
    [
      { p: ["a", "e"] },
      [{ essential: false, subset_of: ["a", "b", "c"] }],
      { p: ["a"] },
    ],
    [
      { p: ["d", "e"] },
      [{ essential: true, subset_of: ["a", "b", "c"] }],
      { p: [] },
    ],
    [
      { p: ["d", "e"] },
      [{ essential: false, subset_of: ["a", "b", "c"] }],
      { p: [] },
    ],
    [{}, [{ essential: false, subset_of: ["a", "b", "c"] }], {}],
    [{ p: "a" }, [{ value: "b" }], { p: "b" }],
    [{ p: "a", q: 1 }, [{ value: null }], { q: 1 }],
    [{}, [{ add: ["a"] }], { p: ["a"] }],
    [
      { p: ["a"] },
      [{ add: ["a", "b"] }, { add: ["c"] }],
      { p: ["a", "b", "c"] },
    ],
    [{}, [{ default: false }], { p: false }],
    [{ p: "a" }, [{ default: "b" }], { p: "a" }],
    [{}, [{ one_of: ["a"] }], {}],
    [
      { p: { a: 1, b: 2 } },
      [{ one_of: [{ b: 2, a: 1 }] }],
      { p: { a: 1, b: 2 } },
    ],
    [
      { p: ["a", "b"] },
      [{ superset_of: ["a"] }, { superset_of: ["b"] }],
      { p: ["a", "b"] },
    ],
    [{ p: 1 }, [{ essential: true }, { essential: false }], { p: 1 }],
  ])("turns %j with %j into %j", (input, policies, output) => {
    expect(run(input, ...policies)).toStrictEqual(output);
  });

  it("leaves another entity type and a prototype name alone", () => {
    const policy = resolveMetadataPolicy([
      { metadata_policy: { t: { constructor: { default: "a" } } } },
    ]);
    expect(applyMetadataPolicy(policy, "other", { p: 1 })).toStrictEqual({
      p: 1,
    });
    expect(Object.entries(applyMetadataPolicy(policy, "t", {}))).toStrictEqual([
      ["constructor", "a"],
    ]);
  });
});
