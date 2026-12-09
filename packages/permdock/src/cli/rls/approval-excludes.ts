import type { Policy } from "../../core/policy-types.ts";
import type { RlsSqlContext } from "../sql/context.ts";

import { graphHelper, graphSqlName } from "../sql/names.ts";
import { qualified, quoteLiteral } from "../sql/quote.ts";
import { subjectIdSql } from "../sql/subject.ts";

/**
 * `rls.approvals`' separation-of-duties check; `permdock_is_approver` calls it
 * for an `excluding` approver.
 */
export const APPROVER_EXCLUDED = "permdock_approver_excluded";

type Selector = { readonly resource: string; readonly relation: string };

/**
 * Every plain `relation()` selector (no `through`, no `depth`) that a grant's
 * `approval.excludes` names, once each and in order. Others are left out, so
 * `permdock_approver_excluded` counts them as held: they refuse.
 */
export function approvalExcludeSelectors(policy: Policy): readonly Selector[] {
  const seen = new Map<string, Selector>();
  for (const grant of policy.grants) {
    const approval = grant.approval;
    if (approval === undefined || approval === "human") {
      continue;
    }
    for (const item of approval.excludes ?? []) {
      if (
        item.through !== undefined ||
        (item.depth ?? 0) > 0 ||
        graphSqlName(item.resource) === undefined
      ) {
        continue;
      }
      seen.set(`${item.resource}|${item.relation}`, {
        resource: item.resource,
        relation: item.relation,
      });
    }
  }
  return [...seen.values()].toSorted((x, y) =>
    `${x.resource}.${x.relation}`.localeCompare(`${y.resource}.${y.relation}`),
  );
}

/** Whether any approval of the policy names a selector in `approvers.excludes`. */
export function hasApprovalExcludes(policy: Policy): boolean {
  return policy.grants.some(
    (grant) =>
      grant.approval !== undefined &&
      grant.approval !== "human" &&
      (grant.approval.excludes?.length ?? 0) > 0,
  );
}

/**
 * `permdock_approver_excluded(p_excludes jsonb, p_on text)`: true when the
 * signed-in user holds any selector of `p_excludes` (`[{ resource, relation
 * }]`) on the row `p_on`, read through `permitted_<resource>_ids(relation)`. It
 * fails closed: no user, no row, a selector the policy does not declare or one
 * the database cannot read answers true.
 */
export function approverExcludedSql(ctx: RlsSqlContext): string {
  const fn = qualified(ctx, APPROVER_EXCLUDED);
  const arms = (ctx.approvalExcludes ?? []).map(
    (item) =>
      `      when ${quoteLiteral(`${item.resource}|${item.relation}`)} then
        v_held := p_on in (select i.id::text from ${qualified(ctx, graphHelper(item.resource))}(${quoteLiteral(item.relation)}) i(id));`,
  );
  return `
-- approvers: separation of duties; true when the signed-in user holds an excluded relation on the row, and when that cannot be read
create or replace function ${fn}(p_excludes jsonb, p_on text)
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_item jsonb;
  v_held boolean;
begin
  if coalesce(${subjectIdSql(ctx)}::text, '') = '' or coalesce(p_on, '') = '' then
    return true;
  end if;
  if jsonb_typeof(p_excludes) is distinct from 'array' or jsonb_array_length(p_excludes) = 0 then
    return true;
  end if;
  for v_item in select value from jsonb_array_elements(p_excludes) loop
    v_held := null;
    case (v_item ->> 'resource') || '|' || (v_item ->> 'relation')
${arms.join("\n")}
      else
        return true;
    end case;
    if v_held is distinct from false then
      return true;
    end if;
  end loop;
  return false;
exception when others then
  return true;
end;
$$;
revoke execute on function ${fn}(jsonb, text) from public, anon, authenticated;
`;
}
