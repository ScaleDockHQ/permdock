import type { Arbitrary, LetrecTypedTie } from "fast-check";

import {
  anything,
  array,
  boolean,
  constant,
  constantFrom,
  date,
  double,
  integer,
  letrec,
  oneof,
  option,
  record,
  string,
  stringify,
  toStringMethod,
  tuple,
} from "fast-check";
import { z } from "zod";

import type {
  Condition,
  ConditionRef,
  ConditionValue,
} from "../../src/conditions/ast.ts";
import type { Policy } from "../../src/core/policy-types.ts";
import type { Subject } from "../../src/core/subject.ts";

import {
  allow,
  definePermissions,
  definePolicy,
  deny,
  resource,
  role,
} from "../../src/index.ts";

/**
 * Generators shared by the property tests. Conditions are generated over one
 * typed table, `TABLE_COLUMNS`, so every backend can run them: the evaluator,
 * the JSON form, the ORM `where` compilers and the RLS SQL.
 */

/** The table the generated conditions read, with each column's Postgres type. */
export const TABLE_COLUMNS = {
  s: "text",
  n: "double precision",
  b: "boolean",
  at: "timestamptz",
  tags: "text[]",
} as const;

export type Column = keyof typeof TABLE_COLUMNS;

/** The JSON Schema of the table's resource, as `permdock rls` reads it. */
export const TABLE_SCHEMA = {
  type: "object",
  properties: {
    id: { type: "string" },
    s: { type: ["string", "null"] },
    n: { type: ["number", "null"] },
    b: { type: ["boolean", "null"] },
    at: { type: ["string", "null"], format: "date-time" },
    tags: { type: ["array", "null"], items: { type: "string" } },
  },
} as const;

export type Row = {
  readonly id: string;
  readonly s: string | null;
  readonly n: number | null;
  readonly b: boolean | null;
  readonly at: Date | null;
  readonly tags: readonly (string | null)[] | null;
};

/** The subject fields the generated refs read. */
export type GeneratedSubject = Subject & {
  readonly principal: NonNullable<Subject["principal"]> & {
    readonly claims: Readonly<Record<string, unknown>>;
  };
};

// Postgres `text` cannot hold U+0000, so no generated string carries it.
const noNul = (value: string): boolean => !value.includes("\u0000");

/**
 * Strings that collide often enough to match: the LIKE metacharacters, case
 * pairs, a combining mark and a character outside the BMP.
 */
const STRING_POOL = [
  "",
  "a",
  "A",
  "ab",
  "b",
  "%",
  "_",
  "\\",
  "a%",
  "é",
  "é",
  "😀",
  "￿",
] as const;

export const anyString: Arbitrary<string> = oneof(
  constantFrom(...STRING_POOL),
  string({ unit: "binary", maxLength: 6 }).filter(noNul),
);

/**
 * Strings whose UTF-16 order is their code point order and whose characters
 * sort by code point: no surrogate pairs, nothing from U+D800 up. `gt`, `gte`,
 * `lt` and `lte` on strings use it, because ordering is the database
 * collation's business (concepts/conditions, Semantics): the parity database
 * uses the `C` collation, which orders by code point, and JavaScript orders
 * UTF-16 code units, which differ above U+D7FF.
 */
export const orderedString: Arbitrary<string> = oneof(
  constantFrom("", "a", "A", "ab", "b", "%", "é"),
  string({
    unit: integer({ min: 1, max: 0xd7_ff }).map((code) =>
      String.fromCodePoint(code),
    ),
    maxLength: 5,
  }),
);

export const anyNumber: Arbitrary<number> = oneof(
  constantFrom(
    0,
    -0,
    1,
    -1,
    0.5,
    2 ** 53,
    -(2 ** 53),
    Number.MAX_VALUE,
    -Number.MAX_VALUE,
    Number.MIN_VALUE,
    Number.EPSILON,
  ),
  integer({ min: -3, max: 3 }),
  double({ noNaN: true, noDefaultInfinity: true }),
);

const DATE_POOL = [
  new Date("2026-12-15T00:00:00.000Z"),
  new Date("2026-12-15T00:00:00.001Z"),
  new Date("1970-01-01T00:00:00.000Z"),
] as const;

// Years 1 to 9999: the range both an ISO 8601 string and Postgres read.
export const anyDate: Arbitrary<Date> = oneof(
  constantFrom(...DATE_POOL),
  date({
    min: new Date("0001-01-01T00:00:00.000Z"),
    max: new Date("9999-12-31T23:59:59.999Z"),
    noInvalidDate: true,
  }),
);

const ID_POOL = ["u1", "u2", "a", "😀"] as const;

/** Claim names the generated refs read: one scalar and one list per column type. */
export const CLAIMS = {
  s: { scalar: "cs", list: "ls" },
  n: { scalar: "cn", list: "ln" },
  b: { scalar: "cb", list: "lb" },
} as const;

const CLAIM_NAMES = ["cs", "cn", "cb", "ls", "ln", "lb"] as const;

/**
 * A signed-in subject with claims. Each claim holds values of its column's
 * type, `null`, or is missing: an ORM binds a claim as a parameter of the
 * column's type, so a claim of another type is a type error in the query, not a
 * decision.
 */
export const subjectArbitrary: Arbitrary<GeneratedSubject> = record({
  id: constantFrom(...ID_POOL),
  cs: option(oneof(constantFrom(...ID_POOL), anyString), { nil: null }),
  cn: option(anyNumber, { nil: null }),
  cb: option(boolean(), { nil: null }),
  ls: option(array(option(anyString, { nil: null }), { maxLength: 3 }), {
    nil: null,
  }),
  ln: option(array(anyNumber, { maxLength: 3 }), { nil: null }),
  lb: option(array(boolean(), { maxLength: 2 }), { nil: null }),
  absent: array(constantFrom(...CLAIM_NAMES), { maxLength: 6 }),
  live: boolean(),
}).map(({ id, absent, live, ...claims }): GeneratedSubject => {
  const kept = Object.fromEntries(
    Object.entries(claims).filter(
      ([name]) => !absent.some((item) => item === name),
    ),
  );
  return {
    principal: { id, claims: kept },
    context: {},
    ...(live ? { liveSession: true as const } : {}),
  };
});

export const rowsArbitrary: Arbitrary<readonly Row[]> = array(
  record({
    s: option(oneof(constantFrom(...ID_POOL), anyString), { nil: null }),
    n: option(anyNumber, { nil: null }),
    b: option(boolean(), { nil: null }),
    at: option(anyDate, { nil: null }),
    tags: option(array(option(anyString, { nil: null }), { maxLength: 3 }), {
      nil: null,
    }),
  }),
  { minLength: 1, maxLength: 6 },
).map((rows) => rows.map((row, index) => ({ id: `r${index}`, ...row })));

type ValueKind = "literal" | "ordered" | "list";

const claimRef = (name: string): Arbitrary<ConditionRef> =>
  constant({ ref: `principal.claims.${name}` });

/**
 * A literal of `column`'s type, or a ref that resolves to one. An ordering
 * comparison on `s` takes `orderedString` literals only, since the subject's id
 * and claims are drawn from every string.
 */
function valueOf(column: Column, kind: ValueKind): Arbitrary<ConditionValue> {
  const refs = kind === "literal";
  switch (column) {
    case "s":
      return kind === "ordered"
        ? orderedString
        : oneof(
            anyString,
            constantFrom(...ID_POOL),
            ...(refs
              ? [constant({ ref: "principal.id" }), claimRef(CLAIMS.s.scalar)]
              : []),
          );
    case "n":
      return oneof(
        anyNumber,
        ...(kind === "list" ? [] : [claimRef(CLAIMS.n.scalar)]),
      );
    case "b":
      return oneof(
        boolean(),
        ...(kind === "list" ? [] : [claimRef(CLAIMS.b.scalar)]),
      );
    case "at":
      return anyDate.map((value) => ({ date: value.toISOString() }));
    case "tags":
      return anyString;
    default: {
      const exhaustive: never = column;
      return exhaustive;
    }
  }
}

const SCALARS = ["s", "n", "b", "at"] as const;

const compare = (
  op: "eq" | "ne" | "gt" | "gte" | "lt" | "lte",
): Arbitrary<Condition> =>
  constantFrom(...SCALARS).chain((field) =>
    oneof(
      {
        weight: 6,
        arbitrary: valueOf(
          field,
          op === "eq" || op === "ne" ? "literal" : "ordered",
        ),
      },
      { weight: 1, arbitrary: constant(null) },
    ).map((value): Condition => ({ op, field, value })),
  );

const membership = (op: "in" | "notIn"): Arbitrary<Condition> =>
  constantFrom("s", "n", "b").chain((field) =>
    oneof(
      {
        weight: 4,
        arbitrary: array(
          oneof(
            { weight: 5, arbitrary: valueOf(field, "list") },
            { weight: 1, arbitrary: constant(null) },
          ),
          { maxLength: 4 },
        ),
      },
      { weight: 1, arbitrary: claimRef(CLAIMS[field].list) },
    ).map((value): Condition => ({ op, field, value })),
  );

type Trees = { readonly condition: Condition; readonly twin: Condition };

type Tie = LetrecTypedTie<Trees>;

/**
 * Which tree a compound operator recurses into: any condition, or a
 * `sqlFunction` twin, which must not nest another `sqlFunction`.
 */
type Tree = keyof Trees;

/**
 * `minChildren` 0 lets `and` and `or` be empty, as the engine builds them; a
 * policy refuses an empty one, so policy conditions take 1.
 */
type TreeShape = { readonly minChildren: 0 | 1 };

/**
 * How each operator is generated, or why it is not. The record is keyed by
 * every `Condition["op"]`, so a new operator fails the typecheck until it is
 * generated here or its reason is written down.
 */
export const OPERATORS: {
  readonly [Op in Condition["op"]]:
    | {
        readonly generate: (
          tie: Tie,
          tree: Tree,
          shape: TreeShape,
        ) => Arbitrary<Condition>;
      }
    | { readonly skip: string };
} = {
  eq: { generate: () => compare("eq") },
  ne: { generate: () => compare("ne") },
  gt: { generate: () => compare("gt") },
  gte: { generate: () => compare("gte") },
  lt: { generate: () => compare("lt") },
  lte: { generate: () => compare("lte") },
  contains: {
    generate: () =>
      oneof(
        tuple(constant("s"), anyString),
        tuple(constant("tags"), anyString),
      ).map(([field, value]): Condition => ({ op: "contains", field, value })),
  },
  in: { generate: () => membership("in") },
  notIn: { generate: () => membership("notIn") },
  isNull: {
    generate: () =>
      tuple(constantFrom(...SCALARS, "tags"), boolean()).map(
        ([field, value]): Condition => ({ op: "isNull", field, value }),
      ),
  },
  and: {
    generate: (tie, tree, shape) =>
      array(tie(tree), { minLength: shape.minChildren, maxLength: 3 }).map(
        (conditions): Condition => ({ op: "and", conditions }),
      ),
  },
  or: {
    generate: (tie, tree, shape) =>
      array(tie(tree), { minLength: shape.minChildren, maxLength: 3 }).map(
        (conditions): Condition => ({ op: "or", conditions }),
      ),
  },
  not: {
    generate: (tie, tree) =>
      tie(tree).map((condition): Condition => ({ op: "not", condition })),
  },
  sqlFunction: {
    // The function body is the application's SQL; PermDock promises parity
    // for the twin, which `rls.inlineFunctions` emits in its place.
    generate: (tie) =>
      tie("twin").map((twin): Condition => ({
        op: "sqlFunction",
        name: "app_check",
        args: [{ field: "s" }],
        twin,
      })),
  },
  liveSession: { generate: () => constant({ op: "liveSession" }) },
  memberOf: {
    skip: "needs a membership table per scope; tests/integration rls parity and the conformance where runner cover it",
  },
  related: {
    skip: "needs a relation graph and a closure table; tests/integration orm-graph covers it",
  },
  opaque: {
    skip: "not portable by design: the evaluator answers false and the SQL is the application's own text",
  },
};

/** The operators `conditionArbitrary` generates. */
export const GENERATED_OPS: readonly Condition["op"][] = Object.entries(
  OPERATORS,
).flatMap(([op, entry]) =>
  // SAFETY: the keys of OPERATORS are exactly the Condition ops.
  "generate" in entry ? [op as Condition["op"]] : [],
);

const ANY_SHAPE: TreeShape = { minChildren: 0 };

/**
 * Condition trees over `TABLE_COLUMNS`, built from `OPERATORS`. `maxDepth`
 * bounds the nesting of `and`, `or`, `not` and `sqlFunction`.
 */
export function conditionArbitrary(
  maxDepth = 4,
  shape: TreeShape = ANY_SHAPE,
): Arbitrary<Condition> {
  const pick = (tie: Tie, tree: Tree): Arbitrary<Condition> =>
    oneof(
      { depthSize: "small", maxDepth },
      ...Object.entries(OPERATORS).flatMap(([op, entry]) =>
        "generate" in entry && (tree === "condition" || op !== "sqlFunction")
          ? [entry.generate(tie, tree, shape)]
          : [],
      ),
    );
  return letrec<Trees>((tie) => ({
    condition: pick(tie, "condition"),
    twin: pick(tie, "twin"),
  })).condition;
}

/** Every operator in `condition`, nested ones included. */
export function opsOf(condition: Condition): Condition["op"][] {
  switch (condition.op) {
    case "and":
    case "or":
      return [condition.op, ...condition.conditions.flatMap(opsOf)];
    case "not":
      return [condition.op, ...opsOf(condition.condition)];
    case "sqlFunction":
      return [condition.op, ...opsOf(condition.twin)];
    case "eq":
    case "ne":
    case "gt":
    case "gte":
    case "lt":
    case "lte":
    case "contains":
    case "in":
    case "notIn":
    case "isNull":
    case "memberOf":
    case "related":
    case "opaque":
    case "liveSession":
      return [condition.op];
    default: {
      const exhaustive: never = condition;
      return exhaustive;
    }
  }
}

/** One generated grant, before it becomes an `allow` or a `deny`. */
export type GrantSpec = {
  readonly effect: "allow" | "deny";
  readonly action: "read" | "update";
  readonly where?: Condition;
  /** A closure in place of `where`: one that answers, or one that throws. */
  readonly closure?: boolean | "throws";
  readonly approval?: true;
};

/** Roles `r0`, `r1`, ... in order, each with its grants. */
export type PolicySpec = readonly (readonly GrantSpec[])[];

export const ACTIONS = ["read", "update"] as const;

export const grantSpecArbitrary: Arbitrary<GrantSpec> = record(
  {
    effect: constantFrom("allow", "deny"),
    action: constantFrom(...ACTIONS),
    body: oneof(
      { weight: 3, arbitrary: constant(undefined) },
      { weight: 4, arbitrary: conditionArbitrary(3, { minChildren: 1 }) },
      {
        weight: 1,
        arbitrary: constantFrom<boolean | "throws">(true, false, "throws"),
      },
    ),
    approval: boolean(),
  },
  { requiredKeys: ["effect", "action", "body", "approval"] },
).map(({ effect, action, body, approval }): GrantSpec => ({
  effect,
  action,
  ...(body === undefined
    ? {}
    : typeof body === "object"
      ? { where: body }
      : { closure: body }),
  ...(approval && effect === "allow" ? { approval: true as const } : {}),
}));

export const policySpecArbitrary: Arbitrary<PolicySpec> = array(
  array(grantSpecArbitrary, { maxLength: 4 }),
  { minLength: 1, maxLength: 4 },
);

/**
 * The roles a user holds: some of the policy's, maybe repeated, maybe one the
 * policy does not define.
 */
export function heldRolesArbitrary(
  spec: PolicySpec,
): Arbitrary<readonly string[]> {
  return array(
    oneof(
      {
        weight: 5,
        arbitrary: integer({ min: 0, max: spec.length - 1 }).map(
          (index) => `r${String(index)}`,
        ),
      },
      { weight: 1, arbitrary: constant("ghost") },
    ),
    { maxLength: 4 },
  );
}

/**
 * A value that is not a valid row, built on demand: fast-check probes every
 * generated value with `in`, so a proxy that throws cannot be one itself.
 */
export type Malformed = { readonly make: () => unknown };

function malformed(label: string, make: () => unknown): Malformed {
  // fast-check prints the label in a counterexample in place of the thunk.
  const value: Malformed & { readonly [toStringMethod]: () => string } = {
    make,
    [toStringMethod]: () => label,
  };
  return value;
}

function fixed(label: string, value: unknown): Arbitrary<Malformed> {
  return constant(malformed(label, () => value));
}

const throwingProxy = (): unknown =>
  new Proxy(
    {},
    {
      get: () => {
        throw new Error("proxy get throws");
      },
      has: () => {
        throw new Error("proxy has throws");
      },
      ownKeys: () => {
        throw new Error("proxy ownKeys throws");
      },
      getOwnPropertyDescriptor: () => {
        throw new Error("proxy descriptor throws");
      },
      getPrototypeOf: () => {
        throw new Error("proxy prototype throws");
      },
    },
  );

/**
 * Values that are not a valid row: wrong types, prototype keys, a cycle,
 * getters and proxies that throw, deep nesting, symbols and bigints.
 */
export const malformedDataArbitrary: Arbitrary<Malformed> = oneof(
  anything({ maxDepth: 3, withBigInt: true, withNullPrototype: true }).map(
    (value) => malformed(stringify(value), () => value),
  ),
  fixed(
    "__proto__ key",
    JSON.parse('{"id":"r0","__proto__":{"s":"a","b":true}}'),
  ),
  fixed(
    "constructor key",
    JSON.parse('{"id":"r0","constructor":{"prototype":{"b":true}}}'),
  ),
  fixed("inherited fields", Object.create({ id: "r0", s: "a", b: true, n: 1 })),
  fixed("symbol", Symbol("row")),
  fixed("function", () => true),
  fixed("bigint", 1n),
  fixed("string", "r0"),
  fixed("undefined", undefined),
  rowsArbitrary.map(([row]) =>
    malformed(`cyclic ${stringify(row)}`, () => {
      const cyclic: Record<string, unknown> = { ...row };
      cyclic["self"] = cyclic;
      cyclic["tags"] = [cyclic];
      return cyclic;
    }),
  ),
  rowsArbitrary.map(([row]) =>
    malformed(`throwing getter on s of ${stringify(row)}`, () =>
      Object.defineProperty({ ...row }, "s", {
        enumerable: true,
        get: () => {
          throw new Error("getter throws");
        },
      }),
    ),
  ),
  constant(malformed("throwing proxy", throwingProxy)),
  integer({ min: 1000, max: 5000 }).map((depth) =>
    malformed(`depth ${String(depth)}`, () => {
      let nested: unknown = { id: "r0", s: "a" };
      for (let level = 0; level < depth; level += 1) {
        nested = { id: "r0", tags: [nested] };
      }
      return nested;
    }),
  ),
  rowsArbitrary.map(([row]) =>
    malformed(`symbol key on ${stringify(row)}`, () => ({
      ...row,
      [Symbol("extra")]: true,
    })),
  ),
  rowsArbitrary.map(([row]) =>
    malformed(`NaN n on ${stringify(row)}`, () => ({ ...row, n: Number.NaN })),
  ),
  rowsArbitrary.map(([row]) =>
    malformed(`invalid date on ${stringify(row)}`, () => ({
      ...row,
      at: new Date(Number.NaN),
    })),
  ),
);

const Doc = z.object({
  id: z.string(),
  s: z.string().nullable(),
  n: z.number().nullable(),
  b: z.boolean().nullable(),
  at: z.date().nullable(),
  tags: z.array(z.string().nullable()).nullable(),
});

/** The resource the generated policies grant on; its fields are `Row`'s. */
export const docPermissions = definePermissions({
  doc: resource(Doc, { id: "id", actions: [...ACTIONS] }),
});

export type DocUser = {
  readonly id: string;
  readonly roles: readonly string[];
};

function grantOf(spec: GrantSpec): ReturnType<typeof allow> {
  const permission = docPermissions.doc[spec.action];
  const build = spec.effect === "allow" ? allow : deny;
  if (spec.closure !== undefined) {
    const answer = spec.closure;
    return build(permission, (): boolean => {
      if (answer === "throws") {
        throw new Error("closure throws");
      }
      return answer;
    });
  }
  return build(permission, {
    ...(spec.where === undefined ? {} : { where: spec.where }),
    ...(spec.approval === true ? { approval: "human" as const } : {}),
  });
}

/** The policy `spec` describes: role `rN` holds the grants at index N. */
export function buildPolicy(spec: PolicySpec): Policy<DocUser> {
  return definePolicy(docPermissions, {
    roles: spec.map((grants, index) =>
      role(
        `r${String(index)}`,
        grants.flatMap((grant) => grantOf(grant)),
      ),
    ),
    subject: (user: DocUser) => ({ id: user.id, roles: [...user.roles] }),
  });
}

/**
 * How a hosted store, sink or source misbehaves: it throws, rejects, never
 * settles, or answers a value of the wrong shape.
 */
export type Fault =
  | { readonly kind: "throws" }
  | { readonly kind: "rejects" }
  | { readonly kind: "hangs" }
  | { readonly kind: "garbage"; readonly value: Malformed };

export const faultArbitrary: Arbitrary<Fault> = oneof(
  constant({ kind: "throws" } as const),
  constant({ kind: "rejects" } as const),
  constant({ kind: "hangs" } as const),
  malformedDataArbitrary.map((value) => ({ kind: "garbage", value }) as const),
);

/** A method that misbehaves as `fault` says, whatever it is called with. */
export function faulty(fault: Fault): () => unknown {
  return () => {
    switch (fault.kind) {
      case "throws": {
        throw new Error("store throws");
      }
      case "rejects": {
        return Promise.reject(new Error("store rejects"));
      }
      case "hangs": {
        return new Promise(() => {
          // Never settles.
        });
      }
      case "garbage": {
        return fault.value.make();
      }
      default: {
        const exhausted: never = fault;
        return exhausted;
      }
    }
  };
}
