import type { Grant, Policy } from "./policy-types.ts";

const ROW_GRANTEES: ReadonlySet<string> = new Set([
  "relation",
  "plan",
  "actor",
  "assurance",
  "bot",
  "inherit",
]);

/**
 * Whether a grant depends on more than the role and the scope: a row or body
 * condition, a closure, a field list, a purpose, a break-glass override, a
 * validity window, a `requires`, or a relation, plan, actor or assurance
 * grantee. The SQL helpers (`permdock_has`, `permitted_<scope>_ids`) check only
 * role and scope, so a policy that calls them for such a permission would widen
 * access.
 *
 * A deny that names `fields` is left out: it never refuses a whole row
 * (`grantCoversField` skips it when no field is asked), so the row answer the
 * helpers give is the one `can()` gives. `rls.fieldWrites` and `rls.fieldViews`
 * enforce it on the columns.
 */
export function grantHasRowConditions(
  grant: Grant,
  options: { readonly assuranceChecked?: boolean } = {},
): boolean {
  if (
    grant.effect === "deny" &&
    grant.fields !== undefined &&
    grant.fields.length > 0
  ) {
    return false;
  }
  const grantees = Array.isArray(grant.to) ? grant.to : [grant.to];
  return (
    grant.where !== undefined ||
    grant.check !== undefined ||
    grant.closure !== undefined ||
    !grant.portable ||
    grant.fields !== undefined ||
    grant.purpose !== undefined ||
    grant.breakGlass !== undefined ||
    grant.validity !== undefined ||
    grant.requires !== undefined ||
    grantees.some(
      (grantee: { readonly kind: string }) =>
        ROW_GRANTEES.has(grantee.kind) &&
        !(
          options.assuranceChecked === true &&
          grantee.kind === "assurance" &&
          grant.effect === "allow"
        ),
    )
  );
}

function assuranceOf(grant: Grant): string | undefined {
  const grantees = Array.isArray(grant.to) ? grant.to : [grant.to];
  const assured = grantees.flatMap(
    (grantee: { readonly kind: string } | undefined) =>
      grantee?.kind === "assurance" ? [grantee] : [],
  );
  return assured.length === 0 ? undefined : JSON.stringify(assured);
}

function mixedAssuranceKeys(
  groups: readonly (readonly Grant[])[],
): ReadonlySet<string> {
  const keys = new Set<string>();
  for (const grants of groups) {
    const byKey = new Map<string, Set<string | undefined>>();
    for (const grant of grants) {
      if (grant.hosted === undefined && grant.effect === "allow") {
        byKey.set(
          grant.permission.key,
          (byKey.get(grant.permission.key) ?? new Set()).add(
            assuranceOf(grant),
          ),
        );
      }
    }
    for (const [key, requirements] of byKey) {
      if (
        requirements.size > 1 &&
        [...requirements].some((r) => r !== undefined)
      ) {
        keys.add(key);
      }
    }
  }
  return keys;
}

/** Per permission key, whether any code grant for it has row conditions. */
export function policyRowConditionKeys(
  policy: Policy,
  options: { readonly assuranceChecked?: boolean } = {},
): ReadonlySet<string> {
  const keys = new Set<string>();
  for (const grant of [
    ...policy.grants,
    ...policy.roles.flatMap((binding) => binding.grants),
  ]) {
    if (grant.hosted === undefined && grantHasRowConditions(grant, options)) {
      keys.add(grant.permission.key);
    }
  }
  if (options.assuranceChecked === true) {
    for (const key of mixedAssuranceKeys([
      policy.grants,
      ...policy.roles.map((binding) => binding.grants),
    ])) {
      keys.add(key);
    }
  }
  return keys;
}
