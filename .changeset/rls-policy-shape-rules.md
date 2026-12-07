---
"permdock": minor
---

Breaking: `permdock rls migrate` writes tenant predicates as `col = any(array(select ...))`, and the doctor checks the shape and clauses of every policy.

- `rls migrate` rewrites the `row`, `membership` and `role` forms to `(col = any(array(select permdock.<helper>(...))))` instead of `(col in (select ...))`. Inside a policy, Postgres keeps the `in` form as a hashed filter over every row; the array form is one helper call and an index condition. On 100,000 rows, an unfiltered read went from about 5 ms and 839 buffers to about 0.1 ms and 8 buffers. Both forms admit the same rows.
- `rls migrate --rewrite-shape --sql <dir>` moves hand-written policies to the array form. `--dry-run` prints a diff and the count. It keeps comments, extra conditions and `with check`, and skips a column no index leads with, because the array form is slower there.
- `permdock supabase inspect` (`rls.tableReads`), PD128, PD137, `rls report` and `codemod bsb-access-tags` read a tenant select policy written as `= any(array(select ...))` or with the `_id_array` helper as `tenant`, as they read the `in` form, so moving a policy to the array form keeps its table `tenant`.
- PD147, `--rewrite-shape` and the helpers-only indexes count only a btree index that is not partial, or one whose only predicate is `<column> is not null`. A partial index cannot serve an unfiltered read in the array form.
- `permdock rls check` runs the policy rules over SQL files without a database, and exits 1 on an error.
- New doctor checks: PD146 (tenant predicate in the `in` form), PD147 (tenant column without an index), PD148 (`using` on insert, `with check` on select or delete), PD149 (a policy without the clause its command needs), PD150 (duplicate policy name), PD151 (a policy that reads its own table, 42P17), PD152 (a policy for a role without the table privilege its command needs), PD153 (a `realtime.messages` policy on `payload` or `event`, which Realtime never fills) and PD154 (`storage.foldername` in a Storage policy).
- `permdock generate --only rls` writes no deny for a role and command that no allow grants: the role holds no privilege for it, so the restrictive policy never applied.
- The `rls.storage.buckets` policies read the folder with `split_part` instead of `storage.foldername(name)`, the same value for every name at about a tenth of the cost per object.
- With `rls.helpersOnly`, `permdock generate --only rls` writes an index for each tenant column a hand-written policy tests when no index leads with it.
- The PD103 and PD108 fix texts suggested `any((select permitted_<scope>_id_array(...)))`, which does not parse without a cast; they now suggest the array form.

Migration: run `permdock rls check` to list the policies still in the old form and the columns without an index, add the indexes, then run `permdock rls migrate --rewrite-shape --sql supabase/schemas`. Regenerate with `permdock generate --only rls`.
