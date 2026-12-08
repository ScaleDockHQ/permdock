# 0096. Generated policies test a column against a set with = any(array(...))

- Status: accepted
- Date: 2026-12-08

## Context

PermDock wrote three policy tests as `column in (select ...)`: the link capability branch (`"id"::text in (select permdock_capability_ids(...))`), `memberOf` with roles (a subquery over the membership table) and the `sqlFunction` `set` form. In a policy, Postgres keeps that shape as a hashed SubPlan filter, so a read with no filter of its own visits every row. The tenant tests already used `column = any(array(select helper()))`, which runs the helper once as an InitPlan and lets an index condition read the array. PD146 reported the `in` form in hand-written policies only, and nothing checked PermDock's own output.

Measured on Postgres 17.12 (a local Supabase stack, CLI 3.5.0): 200,000 rows in 200 tenants, 10 teams per tenant, indexes on `organization_id` and `team_id`, read with `select id from docs` as an `authenticated` member of one tenant and two teams in other tenants, with `explain (analyze, buffers)`. Each number is the median of five runs after one warm-up.

| Branch                                  | `in (select ...)`       | `= any(array(...))`               |
| --------------------------------------- | ----------------------- | --------------------------------- |
| capability, column compared as text     | 13.78 ms, 2,104 buffers | 14.41 ms, 2,103 buffers           |
| capability, ids cast to the column type | not written             | 0.08 ms, 47 buffers               |
| capability or tenant, as text           | 15.54 ms, 2,201 buffers | 16.59 ms, 2,200 buffers           |
| capability or tenant, typed             | not written             | 1.33 ms, 1,139 buffers (BitmapOr) |
| `memberOf` with roles                   | 10.68 ms, 2,065 buffers | 0.30 ms, 205 buffers              |
| `memberOf` with roles or tenant         | 12.43 ms, 2,097 buffers | 1.22 ms, 1,043 buffers (BitmapOr) |
| `sqlFunction` set                       | 9.07 ms, 2,159 buffers  | 0.42 ms, 299 buffers              |
| `sqlFunction` set or tenant             | 10.63 ms, 2,185 buffers | 1.33 ms, 1,136 buffers (BitmapOr) |
| tenant alone, for reference             | not written             | 1.28 ms, 1,125 buffers            |

Every `in` row is a sequential scan with the subquery as a filter. The array form is an index scan whenever the compared column is the indexed one. The capability branch compares `"id"::text`, and no index on `id` serves a text comparison, so the array form alone changes nothing there; casting the claim's ids to the column's type does. The integration test `rls-policy-shape` repeats the or-ed capability case on 100,000 rows: 6.4 ms and 1,036 buffers for the `in` form, 0.06 ms and 111 buffers for the typed array.

## Decision

- `memberOf` with roles and the `sqlFunction` `set` form compile to `column = any(array(select ...))`.
- The capability branch compiles to `column = any(array(select c.id::<type> from permdock_capability_ids(...) as c(id)))` when the resource schema gives the column a type (the call sits in `from` because a cast on the call deparses as `select (fn(...))::uuid`, which better-supabase's BS386 reads as a per-row call), and to `column::text = any(array(select permdock_capability_ids(...)))` otherwise.
- `tests/cli/generated-policy-shape.test.ts` fails when a `using` clause of any generated SQL file in the repository, or of the three branches above, tests a column with `in (select ...)`. A `related` walk over `permdock_closure` keeps its semi-join and is exempt. A `with check` clause tests one row and is not read.

## Consequences

`permdock generate --only rls` rewrites every policy with one of these branches. A declarative project's schema diff turns each changed policy into `drop policy` and `create policy`; a migrations project gets the new text in its next generated migration. The rows each policy admits do not change: `in` and `= any` agree on empty sets and nulls. A capability claim whose id is not a valid value of the column type now fails the statement instead of matching nothing; `exchangeCapability` only signs ids of the resource, so only a hand-made claim can do that.

## Alternatives considered

- Keep the `in` form and document an index: the measurement shows the index is not used.
- Compare the capability column as text in the array form only: measured, it is as slow as the `in` form.
