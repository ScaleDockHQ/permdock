import { isRecord } from "../../core/compact.ts";

/** The `sval` of each `String` node in a parse-tree list. */
export function svals(list: unknown): readonly string[] {
  return Array.isArray(list)
    ? list.flatMap((item: unknown) =>
        isRecord(item) &&
        isRecord(item["String"]) &&
        typeof item["String"]["sval"] === "string"
          ? [item["String"]["sval"]]
          : [],
      )
    : [];
}

/** The one column a `ColumnRef` names, unqualified. */
function soleColumn(expr: unknown): string | undefined {
  const ref: unknown = isRecord(expr) ? expr["ColumnRef"] : undefined;
  const column = isRecord(ref) ? svals(ref["fields"]) : [];
  return column.length === 1 ? column[0] : undefined;
}

/** Unwraps `TypeCast` layers around an argument expression (e.g. `'key'::text`). */
function unwrapCast(expr: unknown): unknown {
  let current: unknown = expr;
  while (isRecord(current) && isRecord(current["TypeCast"])) {
    current = current["TypeCast"]["arg"];
  }
  return current;
}

/**
 * The `FuncCall` of `select <one of helpers>(...)` with no `from`; `undefined`
 * for any other subquery.
 */
function helperCall(
  subselect: unknown,
  helpers: readonly string[],
): Record<string, unknown> | undefined {
  const select: unknown = isRecord(subselect)
    ? subselect["SelectStmt"]
    : undefined;
  if (!isRecord(select) || select["fromClause"] !== undefined) {
    return undefined;
  }
  const targets = Array.isArray(select["targetList"])
    ? select["targetList"]
    : [];
  const target: unknown =
    targets.length === 1 && isRecord(targets[0])
      ? targets[0]["ResTarget"]
      : undefined;
  const call: unknown =
    isRecord(target) && isRecord(target["val"])
      ? target["val"]["FuncCall"]
      : undefined;
  return isRecord(call) && helpers.includes(svals(call["funcname"]).join("."))
    ? call
    : undefined;
}

/**
 * The key of `select <one of helpers>('<key>')` with no `from`; `undefined` for
 * any other subquery. Unwraps `TypeCast` (`'<key>'::text`) around the
 * constant.
 */
function helperKey(
  subselect: unknown,
  helpers: readonly string[],
): string | undefined {
  const call = helperCall(subselect, helpers);
  if (call === undefined) {
    return undefined;
  }
  const args = Array.isArray(call["args"]) ? call["args"] : [];
  if (args.length !== 1) {
    return undefined;
  }
  const inner = unwrapCast(args[0]);
  const constant: unknown = isRecord(inner) ? inner["A_Const"] : undefined;
  const value: unknown =
    isRecord(constant) && isRecord(constant["sval"])
      ? constant["sval"]["sval"]
      : undefined;
  return typeof value === "string" ? value : undefined;
}

/** Whether `subselect` is a zero-argument `select <helper>()` with no `from`. */
function isZeroArgHelper(subselect: unknown, helper: string): boolean {
  const call = helperCall(subselect, [helper]);
  if (call === undefined) {
    return false;
  }
  const args = call["args"];
  return args === undefined || (Array.isArray(args) && args.length === 0);
}

function checkOf(
  column: string | undefined,
  key: string | undefined,
): { readonly column: string; readonly key: string } | undefined {
  return column === undefined || key === undefined
    ? undefined
    : { column, key };
}

/**
 * A tenant check on `helper`, `<schema>.permitted_<scope>_ids` or its
 * `_by_permission` form, in any of the shapes that test one column against it:
 *
 * - `<column> in (select <helper>('<key>'))`, and `= any (select ...)`;
 * - `<column> = any(array(select <helper>('<key>')))`;
 * - `<column> = any((select
 *   <schema>.permitted_<scope>_id_array('<key>'))::<type>[])`, the array helper
 *   of a `_ids` helper.
 */
export function tenantCheck(
  expr: unknown,
  helper: string,
): { readonly column: string; readonly key: string } | undefined {
  const link: unknown = isRecord(expr) ? expr["SubLink"] : undefined;
  if (isRecord(link)) {
    return link["subLinkType"] === "ANY_SUBLINK"
      ? checkOf(
          soleColumn(link["testexpr"]),
          helperKey(link["subselect"], [helper]),
        )
      : undefined;
  }
  const any: unknown = isRecord(expr) ? expr["A_Expr"] : undefined;
  if (
    !isRecord(any) ||
    any["kind"] !== "AEXPR_OP_ANY" ||
    svals(any["name"]).join("") !== "="
  ) {
    return undefined;
  }
  const column = soleColumn(any["lexpr"]);
  const right: unknown = any["rexpr"];
  const array: unknown = isRecord(right) ? right["SubLink"] : undefined;
  if (isRecord(array) && array["subLinkType"] === "ARRAY_SUBLINK") {
    return checkOf(column, helperKey(array["subselect"], [helper]));
  }
  const cast: unknown = isRecord(right) ? right["TypeCast"] : undefined;
  const inner: unknown = isRecord(cast) ? cast["arg"] : undefined;
  const scalar: unknown = isRecord(inner) ? inner["SubLink"] : undefined;
  if (
    isRecord(scalar) &&
    scalar["subLinkType"] === "EXPR_SUBLINK" &&
    helper.endsWith("_ids")
  ) {
    return checkOf(
      column,
      helperKey(scalar["subselect"], [
        `${helper.slice(0, -"_ids".length)}_id_array`,
      ]),
    );
  }
  return undefined;
}

/**
 * A bare tenant membership check on `<schema>.member_<scope>_ids()` in any of
 * the shapes that test one column against it:
 *
 * - `<column> in (select <helper>())`, and `= any (select ...)`;
 * - `<column> = any(array(select <helper>()))`.
 */
export function memberTenantCheck(
  expr: unknown,
  helper: string,
): { readonly column: string } | undefined {
  const link: unknown = isRecord(expr) ? expr["SubLink"] : undefined;
  if (isRecord(link)) {
    if (
      link["subLinkType"] !== "ANY_SUBLINK" ||
      !isZeroArgHelper(link["subselect"], helper)
    ) {
      return undefined;
    }
    const column = soleColumn(link["testexpr"]);
    return column === undefined ? undefined : { column };
  }
  const any: unknown = isRecord(expr) ? expr["A_Expr"] : undefined;
  if (
    !isRecord(any) ||
    any["kind"] !== "AEXPR_OP_ANY" ||
    svals(any["name"]).join("") !== "="
  ) {
    return undefined;
  }
  const column = soleColumn(any["lexpr"]);
  const right: unknown = any["rexpr"];
  const array: unknown = isRecord(right) ? right["SubLink"] : undefined;
  if (
    column !== undefined &&
    isRecord(array) &&
    array["subLinkType"] === "ARRAY_SUBLINK" &&
    isZeroArgHelper(array["subselect"], helper)
  ) {
    return { column };
  }
  return undefined;
}
