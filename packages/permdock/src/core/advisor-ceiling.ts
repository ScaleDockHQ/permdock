import type { AdvisorSpec, Grant, RoleBinding } from "./policy-types.ts";
import type { Scope } from "./scopes.ts";

import { freezeDeep } from "./freeze.ts";
import { flattenGrantee } from "./grantee.ts";
import { isManagingScope, resolveScope, rootScope } from "./scopes.ts";

/** The allow clipped to the advisor's field ceiling for its resource. */
function clipped(grant: Grant, spec: AdvisorSpec): Grant {
  const ceiling = spec.fields?.[grant.permission.resource];
  if (
    ceiling === undefined ||
    grant.effect !== "allow" ||
    grant.permission.kind === "collection"
  ) {
    return grant;
  }
  const fields =
    grant.fields === undefined
      ? ceiling
      : grant.fields.filter((field) => ceiling.includes(field));
  return freezeDeep({ ...grant, fields: [...fields] });
}

/**
 * Checks every advisor role against the declared scopes and resources and clips
 * its allows to the field ceiling, after role bindings of one name are merged,
 * so a grant added by a second `role()` of the same name is clipped too. Throws
 * on a role that is not on the root scope, a `from` that is neither the root
 * nor a managing scope, a ceiling on an undeclared resource, two advisor roles
 * of one kind with different firms, and a role that is not an advisor role but
 * lists an advisor kind in `for`.
 */
export function withAdvisorCeilings(
  roles: readonly RoleBinding[],
  scopes: readonly Scope[],
  resources: ReadonlySet<string>,
): readonly RoleBinding[] {
  const root = rootScope(scopes);
  const firms = new Map<string, string>();
  const out = roles.map((binding) => {
    const spec = binding.advisor;
    if (spec === undefined) {
      return binding;
    }
    const label = `PermDock: advisorAccess role '${binding.name}'`;
    if (typeof binding.on !== "string" || binding.on !== root) {
      throw new Error(`${label} must be on the root scope ('${root ?? ""}')`);
    }
    const from = resolveScope(scopes, spec.from);
    const scope = scopes.find((item) => item.name === from);
    if (from === undefined || (from !== root && !isManagingScope(scope))) {
      throw new Error(
        `${label}: from '${spec.from}' is neither the root scope nor a managing scope`,
      );
    }
    const firm = firms.get(spec.kind);
    if (firm !== undefined && firm !== from) {
      throw new Error(
        `${label}: kind '${spec.kind}' already has firms of scope '${firm}'`,
      );
    }
    firms.set(spec.kind, from);
    for (const resource of Object.keys(spec.fields ?? {})) {
      if (!resources.has(resource)) {
        throw new Error(
          `${label}: fields names resource '${resource}', which the policy does not declare`,
        );
      }
    }
    const resolved: AdvisorSpec = freezeDeep({ ...spec, from });
    return freezeDeep({
      ...binding,
      for: [spec.kind],
      grants: binding.grants.map((grant) => clipped(grant, resolved)),
      advisor: resolved,
    });
  });
  for (const binding of out) {
    if (binding.advisor !== undefined) {
      continue;
    }
    const kind = binding.for?.find((item) => firms.has(item));
    if (kind !== undefined) {
      throw new Error(
        `PermDock: role '${binding.name}' lists the advisor kind '${kind}' in for; only advisorAccess roles may be held through it`,
      );
    }
  }
  return out;
}

/**
 * Throws when a grant outside the role bindings names an advisor role as its
 * grantee: such a grant would sit outside the field ceiling.
 */
export function assertAdvisorGrantees(
  grants: readonly Grant[],
  roles: readonly RoleBinding[],
): void {
  const advisors = new Set(
    roles.flatMap((binding) =>
      binding.advisor === undefined ? [] : [binding.name],
    ),
  );
  if (advisors.size === 0) {
    return;
  }
  for (const grant of grants) {
    const named = flattenGrantee(grant.to).find(
      (item) => item.kind === "role" && advisors.has(item.role),
    );
    if (named?.kind === "role") {
      throw new Error(
        `PermDock: a grant of '${grant.permission.key}' names the advisor role '${named.role}'; declare it in advisorAccess grants`,
      );
    }
  }
}
