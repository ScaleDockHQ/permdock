---
"permdock": minor
---

Plans and tenant entitlements in RLS. A `plan()` grantee now compiles to a check that the row's tenant holds the plan, so the Data API stops serving a table that a plan or module gates; before, `permdock rls generate` refused it.

- `rls.plans: { table, tenant, plan, expiresAt? }` names the app's table of the plans each tenant holds. The generator adds `<helpers schema>.tenants_with_plan(p_plan text)` and ANDs `<tenant column> = any(array(select tenants_with_plan('<name>')))` into each grant that names a plan: one uncorrelated call per statement, the same InitPlan shape as the role helpers. A name the policy does not declare with `definePlans`, an expired row and a tenant the caller is not a member of hold nothing.
- `database` mode reads the table in the statement, so turning a module off takes effect at the next statement. In `jwt` mode the hook writes `plans` on the root-scope membership entry of a tenant that holds plans (in the claim's object form, inside the existing budget), a trigger on the plans table bumps `authz_ver` for the tenant's members, and the change is live at the next token.
- `Membership.plans` and the `plans` entry of the memberships claim are new optional fields; `plan()` grantees match them inside the active tenant, so `can()` and the database agree. `supabase-claims-v1.json` and `supabase-manifest-v2.json` only gain optional fields, so no format major moves: the manifest adds `rls.plans` and lists `tenants_with_plan` in `rls.helpers`.
- Doctor `PD160` notes a `plan('<name>')` grantee that `definePlans` does not declare. `plan(string)` keeps working in process.
