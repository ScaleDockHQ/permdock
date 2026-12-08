import { isRecord } from "../../core/compact.ts";

/**
 * How a policy tests a column against a PermDock scope helper.
 *
 * - `subquery`: `col in (select permdock.permitted_<scope>_ids('key'))`. In a
 *   policy Postgres keeps it as a hashed SubPlan filter, so no index serves it
 *   and every read without its own tenant filter scans the table.
 * - `array`: `col = any(array(select permdock.permitted_<scope>_ids('key')))`.
 *   The helper runs once as an InitPlan and an index on `col` serves the
 *   array.
 * - `id-array`: `col = any((select
 *   permdock.permitted_<scope>_id_array('key'))::<type>[])`, the same plan as
 *   `array`.
 */
export type TenantPredicateForm = "subquery" | "array" | "id-array";

/** One column tested against a PermDock scope helper inside a policy clause. */
export type TenantPredicate = {
  /** The column name as Postgres folds it, without a table qualifier. */
  readonly column: string;
  /** The helper's own name, such as `permitted_organization_ids`. */
  readonly helper: string;
  readonly form: TenantPredicateForm;
  /**
   * For the `subquery` form, how it is written: `in (select ...)` or `= any
   * (select ...)`, which Postgres plans the same.
   */
  readonly written?: "in" | "= any";
  /**
   * Byte offset of the `in` keyword for the `subquery` form, where a rewrite
   * starts; `-1` for the other forms.
   */
  readonly location: number;
  /**
   * Whether the subquery selects the helper call and nothing else: no `from`,
   * `where`, set operation or second column. Only such a subquery is rewritten
   * mechanically.
   */
  readonly plain: boolean;
};

/**
 * The scope helpers whose result is a set of tenant or scope ids:
 * `permitted_<scope>_ids(key)`, `permitted_<scope>_ids_by_permission(p)` and
 * `member_<scope>_ids()`, plus `permitted_<scope>_id_array(key)` for the array
 * form.
 */
const IDS_HELPER =
  /^(?:permitted_\w+_ids(?:_by_permission)?|member_\w+_ids|permitted_\w+_id_array)$/u;

function names(list: unknown): readonly string[] {
  return (Array.isArray(list) ? list : []).flatMap((part: unknown) => {
    const string: unknown = isRecord(part) ? part["String"] : undefined;
    return isRecord(string) && typeof string["sval"] === "string"
      ? [string["sval"]]
      : [];
  });
}

/**
 * The helper a `FuncCall` names when it is a PermDock ids helper in `schema`,
 * or unqualified.
 */
function idsHelper(node: unknown, schema: string): string | undefined {
  const call: unknown = isRecord(node) ? node["FuncCall"] : undefined;
  if (!isRecord(call)) {
    return undefined;
  }
  const parts = names(call["funcname"]);
  const name = parts.at(-1);
  if (name === undefined || !IDS_HELPER.test(name)) {
    return undefined;
  }
  if (parts.length === 2 && parts[0] !== schema) {
    return undefined;
  }
  return parts.length <= 2 ? name : undefined;
}

/** The column a `ColumnRef` names, without its table; `undefined` otherwise. */
function columnName(node: unknown): string | undefined {
  const ref: unknown = isRecord(node) ? node["ColumnRef"] : undefined;
  if (!isRecord(ref)) {
    return undefined;
  }
  return names(ref["fields"]).at(-1);
}

/**
 * The helper a subquery selects, and whether that is all it does: one target,
 * no `from`, `where`, grouping or set operation.
 */
function selectedHelper(
  subselect: unknown,
  schema: string,
): { readonly helper: string; readonly plain: boolean } | undefined {
  const select: unknown = isRecord(subselect)
    ? subselect["SelectStmt"]
    : undefined;
  if (!isRecord(select)) {
    return undefined;
  }
  if (select["op"] !== undefined && select["op"] !== "SETOP_NONE") {
    // `select a(k) union all select b(k)`: every arm a helper, not plain.
    const left = selectedHelper({ SelectStmt: select["larg"] }, schema);
    const right = selectedHelper({ SelectStmt: select["rarg"] }, schema);
    return left === undefined || right === undefined
      ? undefined
      : { helper: left.helper, plain: false };
  }
  const targets = Array.isArray(select["targetList"])
    ? select["targetList"]
    : [];
  const first: unknown = targets[0];
  const target: unknown = isRecord(first) ? first["ResTarget"] : undefined;
  const helper = idsHelper(
    isRecord(target) ? target["val"] : undefined,
    schema,
  );
  if (helper === undefined) {
    return undefined;
  }
  const plain =
    targets.length === 1 &&
    select["fromClause"] === undefined &&
    select["whereClause"] === undefined &&
    select["groupClause"] === undefined &&
    select["havingClause"] === undefined;
  return { helper, plain };
}

function anyArray(
  expr: Readonly<Record<string, unknown>>,
  schema: string,
): TenantPredicate | undefined {
  if (expr["kind"] !== "AEXPR_OP_ANY" || names(expr["name"])[0] !== "=") {
    return undefined;
  }
  const column = columnName(expr["lexpr"]);
  if (column === undefined) {
    return undefined;
  }
  const right: unknown = expr["rexpr"];
  const sublink: unknown = isRecord(right) ? right["SubLink"] : undefined;
  if (isRecord(sublink) && sublink["subLinkType"] === "ARRAY_SUBLINK") {
    const selected = selectedHelper(sublink["subselect"], schema);
    return selected === undefined
      ? undefined
      : {
          column,
          helper: selected.helper,
          form: "array",
          location: -1,
          plain: selected.plain,
        };
  }
  const cast: unknown = isRecord(right) ? right["TypeCast"] : undefined;
  const inner: unknown = isRecord(cast) ? cast["arg"] : undefined;
  const scalar: unknown = isRecord(inner) ? inner["SubLink"] : undefined;
  if (isRecord(scalar) && scalar["subLinkType"] === "EXPR_SUBLINK") {
    const selected = selectedHelper(scalar["subselect"], schema);
    return selected === undefined
      ? undefined
      : {
          column,
          helper: selected.helper,
          form: "id-array",
          location: -1,
          plain: selected.plain,
        };
  }
  return undefined;
}

/**
 * Every column a policy clause tests against a PermDock ids helper in `schema`,
 * in source order, at any depth of `and`, `or` and `case`.
 */
export function tenantPredicates(
  expr: unknown,
  schema: string,
): readonly TenantPredicate[] {
  const out: TenantPredicate[] = [];
  const visit = (value: unknown): void => {
    if (Array.isArray(value)) {
      for (const item of value) {
        visit(item);
      }
      return;
    }
    if (!isRecord(value)) {
      return;
    }
    for (const [kind, node] of Object.entries(value)) {
      if (kind === "SubLink" && isRecord(node)) {
        const column = columnName(node["testexpr"]);
        const selected =
          node["subLinkType"] === "ANY_SUBLINK" &&
          column !== undefined &&
          (node["operName"] === undefined || names(node["operName"])[0] === "=")
            ? selectedHelper(node["subselect"], schema)
            : undefined;
        if (column !== undefined && selected !== undefined) {
          out.push({
            column,
            helper: selected.helper,
            form: "subquery",
            written: node["operName"] === undefined ? "in" : "= any",
            location:
              typeof node["location"] === "number" ? node["location"] : -1,
            plain: selected.plain,
          });
          continue;
        }
      }
      if (kind === "A_Expr" && isRecord(node)) {
        const found = anyArray(node, schema);
        if (found !== undefined) {
          out.push(found);
          continue;
        }
      }
      visit(node);
    }
  };
  visit(expr);
  return out;
}
