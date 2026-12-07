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

/**
 * The key of `select <one of helpers>('<key>')` with no `from`; `undefined` for
 * any other subquery.
 */
function helperKey(
  subselect: unknown,
  helpers: readonly string[],
): string | undefined {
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
  if (!isRecord(call) || !helpers.includes(svals(call["funcname"]).join("."))) {
    return undefined;
  }
  const args = Array.isArray(call["args"]) ? call["args"] : [];
  const constant: unknown =
    args.length === 1 && isRecord(args[0]) ? args[0]["A_Const"] : undefined;
  const value: unknown =
    isRecord(constant) && isRecord(constant["sval"])
      ? constant["sval"]["sval"]
      : undefined;
  return typeof value === "string" ? value : undefined;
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
