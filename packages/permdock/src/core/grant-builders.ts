import type { Condition } from "../conditions/index.ts";
import type { AppDataSchema } from "./app-data.ts";
import type { AppObligation } from "./decision.ts";
import type { Grantee } from "./grantee.ts";
import type {
  Permission,
  PermissionKind,
  PermissionTree,
} from "./permission-types.ts";
import type {
  ClosureGrantFn,
  Grant,
  GrantCondition,
  GrantMeta,
  GrantOptions,
  ObligationInput,
} from "./policy-types.ts";

import { normalizeWhere } from "../conditions/index.ts";
import { isSubjectRef } from "../conditions/refs.ts";
import { assertAppData, assertMetaValue, parseAppData } from "./app-data.ts";
import { normalizeApproval } from "./approval-normalize.ts";
import { compact, isReadonlyArray, sole } from "./compact.ts";
import { sanitizeFields } from "./fields.ts";
import { freezeDeep } from "./freeze.ts";
import {
  asGrantee,
  flattenGrantee,
  roleNameOf,
  roleScopeOf,
} from "./grantee.ts";
import { assertLimit, normalizeLimit } from "./limit-grants.ts";
import { isPermission, listPermissions } from "./permission-registry.ts";
import { normalizeValidity } from "./validity.ts";

function isClosure(value: unknown): value is ClosureGrantFn {
  return typeof value === "function";
}

export function flattenPermissions(
  input: Permission | readonly (Permission | PermissionTree)[] | PermissionTree,
): Permission[] {
  if (isPermission(input)) {
    return [input];
  }
  if (isReadonlyArray(input)) {
    return input.flatMap((item) => flattenPermissions(item));
  }
  // SAFETY: leaves and arrays returned above, so the remaining input is a PermissionTree.
  return [...listPermissions(input as PermissionTree)];
}

const GROUP = /^[a-z][a-z0-9_-]*$/u;

function grantGroup(group: unknown, key: string): string | undefined {
  if (group === undefined) {
    return undefined;
  }
  if (
    typeof group !== "string" ||
    !GROUP.test(group) ||
    group === "break-glass"
  ) {
    throw new Error(
      // oxlint-disable-next-line typescript/no-base-to-string -- reports the rejected value as written
      `PermDock: group '${String(group)}' on ${key} must be lower case letters, digits, _ or -, start with a letter, and not be break-glass`,
    );
  }
  return group;
}

function exemptPolicies(
  input: readonly string[] | undefined,
  key: string,
  effect: "allow" | "deny",
): readonly string[] | undefined {
  if (input === undefined) {
    return undefined;
  }
  if (effect !== "allow") {
    throw new Error(
      `PermDock: exempt is allowed on an allow only; '${key}' is a deny`,
    );
  }
  if (
    !Array.isArray(input) ||
    input.length === 0 ||
    input.some((item) => typeof item !== "string" || item.trim() === "")
  ) {
    throw new TypeError(
      `PermDock: exempt on '${key}' must be a non-empty list of policy names`,
    );
  }
  // SAFETY: validated above to be a non-empty array of strings.
  return Object.freeze([...new Set(input as readonly string[])]);
}

function makeGrant(
  permission: Permission,
  effect: "allow" | "deny",
  condition: GrantOptions | ClosureGrantFn | undefined,
): Omit<Grant, "role" | "scope"> {
  const toInput = isClosure(condition) ? undefined : condition?.to;
  const to =
    toInput === undefined
      ? ({ kind: "role", role: "", scope: "global" } satisfies Grantee)
      : asGrantee(toInput);
  if (isClosure(condition)) {
    return { permission, effect, to, portable: false, closure: condition };
  }
  const whereInput = condition?.where;
  const checkInput = condition?.check;
  if (whereInput !== undefined && permission.kind === "collection") {
    throw new Error(
      `PermDock: where is not allowed on collection action '${permission.key}'`,
    );
  }
  const where =
    whereInput === undefined ? undefined : normalizeWhere(whereInput);
  const check =
    checkInput === undefined ? undefined : normalizeWhere(checkInput);
  assertLimit(condition?.limit, permission.key);
  const purpose =
    condition?.purpose === undefined || condition.purpose.length === 0
      ? undefined
      : Object.freeze([...new Set(condition.purpose)]);
  const portable = condition?.limit === undefined && purpose === undefined;
  const requires = requiredKey(condition?.requires, permission, effect);
  const exempt = exemptPolicies(condition?.exempt, permission.key, effect);
  return compact<Omit<Grant, "role" | "scope">>({
    permission,
    effect,
    to,
    where,
    check,
    approval: normalizeApproval(condition?.approval, permission.key),
    portable,
    limit: normalizeLimit(condition?.limit),
    fields: sanitizeFields(condition?.fields),
    name: condition?.name,
    group: grantGroup(condition?.group, permission.key),
    meta: grantMeta(condition?.meta, permission.key, undefined),
    obligations: appObligations(condition?.obligations, permission.key, effect),
    purpose,
    validity: normalizeValidity(condition ?? {}, permission.key),
    requires,
    exempt,
  });
}

/**
 * Checks a grant's `meta`: plain JSON, string `description`, `x` through the
 * schema when given.
 */
function grantMeta(
  meta: unknown,
  key: string,
  schema: AppDataSchema<unknown> | undefined,
): GrantMeta | undefined {
  if (meta === undefined) {
    return undefined;
  }
  assertAppData(meta, `meta of a grant on ${key}`);
  // SAFETY: assertAppData proved meta is a plain JSON object; each field is checked below.
  const { description, x } = meta as GrantMeta;
  if (description !== undefined && typeof description !== "string") {
    throw new TypeError(
      `PermDock: meta.description of a grant on ${key} must be a string`,
    );
  }
  return freezeDeep(
    compact<GrantMeta>({
      description,
      x:
        x === undefined
          ? undefined
          : parseAppData(schema, x, `meta.x of a grant on ${key}`),
    }),
  );
}

function appObligations(
  input: readonly ObligationInput[] | undefined,
  key: string,
  effect: "allow" | "deny",
): readonly AppObligation[] | undefined {
  if (input === undefined) {
    return undefined;
  }
  if (effect !== "allow") {
    throw new Error(
      `PermDock: obligations are allowed on an allow only; '${key}' is a deny`,
    );
  }
  const list: unknown = input;
  if (!Array.isArray(list)) {
    throw new TypeError(`PermDock: obligations on '${key}' must be a list`);
  }
  const items: readonly unknown[] = list;
  const seen = new Set<string>();
  const out: AppObligation[] = [];
  for (const item of items) {
    const entry: object | undefined =
      typeof item === "object" && item !== null ? item : undefined;
    const name: unknown =
      typeof item === "string"
        ? item
        : entry === undefined
          ? undefined
          : Reflect.get(entry, "name");
    if (typeof name !== "string" || !GROUP.test(name)) {
      throw new Error(
        `PermDock: obligation '${String(name)}' on '${key}' must be lower case letters, digits, _ or -, starting with a letter`,
      );
    }
    if (seen.has(name)) {
      throw new Error(
        `PermDock: obligation '${name}' is listed twice on '${key}'`,
      );
    }
    seen.add(name);
    const detail: unknown =
      entry === undefined ? undefined : Reflect.get(entry, "detail");
    if (detail === undefined) {
      out.push({ kind: "app", name });
      continue;
    }
    assertMetaValue(detail, `detail of obligation '${name}' on '${key}'`);
    out.push({ kind: "app", name, detail });
  }
  return out.length === 0 ? undefined : freezeDeep(out);
}

/**
 * Re-checks every grant's `meta.x` with the policy's grant schema, keeping the
 * schema output.
 */
export function withGrantSchema(
  grant: Grant,
  schema: AppDataSchema<unknown> | undefined,
): Grant {
  const meta = grant.meta;
  if (schema === undefined || meta?.x === undefined) {
    return grant;
  }
  return freezeDeep({
    ...grant,
    meta: grantMeta(meta, grant.permission.key, schema) ?? meta,
  });
}

function requiredKey(
  input: unknown,
  permission: Permission,
  effect: "allow" | "deny",
): readonly string[] | undefined {
  if (input === undefined) {
    return undefined;
  }
  if (effect !== "allow") {
    throw new Error(
      `PermDock: requires is allowed on an allow only; '${permission.key}' is a deny`,
    );
  }
  if (permission.kind !== "instance") {
    throw new Error(
      `PermDock: requires on '${permission.key}' needs an instance action; a collection action has no row whose scope it can check`,
    );
  }
  const list: readonly unknown[] = Array.isArray(input) ? input : [input];
  if (list.length === 0 || !list.every(isPermission)) {
    throw new TypeError(
      `PermDock: requires on '${permission.key}' must be a permission leaf or a non-empty list of them`,
    );
  }
  return Object.freeze([...new Set(list.map((leaf) => leaf.key))]);
}

const READ_ACTIONS: ReadonlySet<string> = new Set(["read", "list"]);

function andCheck(base: Condition | undefined, next: Condition): Condition {
  return base === undefined ? next : { op: "and", conditions: [base, next] };
}

/**
 * The grants a `cap` stands for: the writes within `max`, and with `above` the
 * writes over it under that approval. Both are ordinary grants whose `check` is
 * a portable comparison on the row the write produces, so generated RLS and the
 * in-process decision agree, and a `where` still reads the current row.
 */
function capGrants(
  permission: Permission,
  options: GrantOptions,
  cap: NonNullable<GrantOptions["cap"]>,
): Omit<Grant, "role" | "scope">[] {
  const key = permission.key;
  const maxIsNumber = typeof cap?.max === "number" && Number.isFinite(cap.max);
  const maxIsRef = isSubjectRef(cap?.max);
  if (
    cap === null ||
    typeof cap !== "object" ||
    typeof cap.field !== "string" ||
    cap.field === "" ||
    (!maxIsNumber && !maxIsRef)
  ) {
    throw new TypeError(
      `PermDock: cap on '${key}' needs a field name and a finite number or tenant.settings ref max`,
    );
  }
  if (READ_ACTIONS.has(permission.action)) {
    throw new Error(
      `PermDock: cap on '${key}' limits a written field; a ${permission.action} action writes nothing`,
    );
  }
  // An update checks the next row against `where` when it has no `check`; keep that
  // once the cap takes the `check` slot.
  const inputCheck =
    options.check ??
    (permission.action === "update" ? options.where : undefined);
  const base =
    inputCheck === undefined ? undefined : normalizeWhere(inputCheck);
  const { cap: _cap, ...rest } = options;
  const lteCond: Condition = { op: "lte", field: cap.field, value: cap.max };
  const within = makeGrant(permission, "allow", {
    ...rest,
    check: andCheck(base, lteCond),
  });
  if (cap.above === undefined) {
    return [within];
  }
  if (options.approval !== undefined) {
    throw new Error(
      `PermDock: cap on '${key}' sets the approval above the limit with 'above'; drop 'approval'`,
    );
  }
  // When max is a ref (e.g. tenant.settings.<key>), an unset setting makes `lte`
  // false so `not(lte)` is true and takes the approval branch.
  const aboveCond: Condition = maxIsRef
    ? { op: "not", condition: lteCond }
    : { op: "gt", field: cap.field, value: cap.max };
  const above = makeGrant(permission, "allow", {
    ...rest,
    approval: cap.above,
    check: andCheck(base, aboveCond),
  });
  return [within, above];
}

export function allow<T, K extends PermissionKind = PermissionKind>(
  permission: Permission<string, T, K> | readonly Permission<string, T, K>[],
  condition?: GrantCondition<T, K>,
): Omit<Grant, "role" | "scope"> | Omit<Grant, "role" | "scope">[];
/**
 * Every action of a resource (`permissions.post`), of several, or of the whole
 * tree, unconditionally. Each grant is listed in the policy as if written out,
 * and an action added to the resource later is granted too.
 */
export function allow(
  permissions: PermissionTree | readonly (Permission | PermissionTree)[],
): Omit<Grant, "role" | "scope"> | Omit<Grant, "role" | "scope">[];
export function allow(
  permission:
    | Permission
    | readonly (Permission | PermissionTree)[]
    | PermissionTree,
  condition?: unknown,
): Omit<Grant, "role" | "scope"> | Omit<Grant, "role" | "scope">[] {
  const permissions = flattenPermissions(permission);
  // SAFETY: T and K only type the caller's closure and where input; makeGrant takes the erased form.
  const input = condition as GrantOptions | ClosureGrantFn | undefined;
  const grants = permissions.flatMap((leaf) =>
    isClosure(input) || input?.cap === undefined
      ? [makeGrant(leaf, "allow", input)]
      : capGrants(leaf, input, input.cap),
  );
  return sole(grants) ?? grants;
}

export function deny<T, K extends PermissionKind = PermissionKind>(
  permission: Permission<string, T, K> | readonly Permission<string, T, K>[],
  condition?: GrantCondition<T, K>,
): Omit<Grant, "role" | "scope"> | Omit<Grant, "role" | "scope">[];
/**
 * Every action of a resource, of several, or of the whole tree,
 * unconditionally.
 */
export function deny(
  permissions: PermissionTree | readonly (Permission | PermissionTree)[],
): Omit<Grant, "role" | "scope"> | Omit<Grant, "role" | "scope">[];
export function deny(
  permission:
    | Permission
    | readonly (Permission | PermissionTree)[]
    | PermissionTree,
  condition?: unknown,
): Omit<Grant, "role" | "scope"> | Omit<Grant, "role" | "scope">[] {
  const permissions = flattenPermissions(permission);
  if (
    typeof condition === "object" &&
    condition !== null &&
    "cap" in condition
  ) {
    throw new Error("PermDock: cap is allowed on an allow only");
  }
  // SAFETY: T and K only type the caller's closure and where input; makeGrant takes the erased form.
  const grants = permissions.map((leaf) =>
    makeGrant(
      leaf,
      "deny",
      condition as GrantOptions | ClosureGrantFn | undefined,
    ),
  );
  return sole(grants) ?? grants;
}

export function flattenGrants(
  grants: readonly (
    | Omit<Grant, "role" | "scope">
    | readonly Omit<Grant, "role" | "scope">[]
  )[],
): Omit<Grant, "role" | "scope">[] {
  const out: Omit<Grant, "role" | "scope">[] = [];
  for (const grant of grants) {
    if (Array.isArray(grant)) {
      // SAFETY: Array.isArray does not narrow a readonly array; the array form is a grant list.
      out.push(...(grant as readonly Omit<Grant, "role" | "scope">[]));
    } else {
      // SAFETY: arrays take the branch above, so this is a single grant.
      out.push(grant as Omit<Grant, "role" | "scope">);
    }
  }
  return out;
}

export function completeGrant(grant: Omit<Grant, "role" | "scope">): Grant {
  const to = flattenGrantee(grant.to);
  const first = to[0];
  const placeholder =
    to.length === 1 && first?.kind === "role" && first.role === "";
  if (placeholder) {
    throw new Error("PermDock: grant is missing to");
  }
  return freezeDeep({
    ...grant,
    role: roleNameOf(grant.to),
    scope: roleScopeOf(grant.to),
  });
}
