# 0104. Chain deciders pass an inactive manager on, and `active` can read an end date

- Status: accepted
- Date: 2026-12-09
- Amends: [0102](./0102-approval-deciders-row-chain-and-depth.md) (how `active` applies to the `chain` walk)

## Context

A consumer compared the `chain` deciders of 0.44.0 with its own hand-written functions on its seeded data: about 12,500 user and request pairs over three deciders, with no difference. Three cases its data did not contain still differed. Each was reproduced on a synthetic staff table in `tests/integration/src/approval-deciders-chain.test.ts` before any change.

1. A manager in the middle of the chain has left. The consumer skips that row and keeps walking, so the manager above decides. In 0.44.0 the `active` filter of `chain` ended the walk at that row, so nobody above them decided until someone moved the reports.
2. A direct manager whose row still has an active status but whose end date is in the past. The consumer refuses them. In 0.44.0 PermDock allowed them, because `active` read only a status column. A manager deciding after their end date is the unsafe direction.
3. A delegate of the direct manager whose cover lists `resources`. The consumer counts it; PermDock did not. The consumer writes the singular subject name into a cover's `resources` (`time_off_request`, `timesheet`, `expense`), while its request tables are plural (`time_off_requests`, `timesheets`, `expenses`). A decider with no `resource`, or with the table name, matches none of those covers. The consumer's own walk does not read `resources` or `permissions` at all, so it also counts a cover limited to expenses when deciding leave.

## Decision

- **Case 1: PermDock was wrong.** In a `chain` decider, `active` now applies where the walk resolves rows to users, not during the walk itself. An inactive manager passes the walk on, like a row without an account. They and their covers decide nothing, and the managers above them still decide. `depth` counts the inactive row as a step. This is the new behavior, with no option to keep the old one: every manager up the chain already decides, so ending the walk at an inactive row only removes the deciders above it. Passing the row on never adds a decider who would not decide if that manager were still active. A team that wants only the direct manager sets `depth: 1`.
- **Case 2: PermDock was missing an option.** `active` takes `endsOn`, a `date` column holding the row's last active day, and `timeZone`, an IANA name that defaults to `UTC`. A row counts while `endsOn` is null or not before today's date in that time zone. The session time zone is never used, so two connections cannot disagree. `active` needs `status` with a list, `endsOn`, or both. The same filter applies to the self-referencing `managers` form, which shares `active`, and to its edge view.
- **Case 3: the consumer is wrong, and its config needs to change.** The decider already has `resource`, the name a cover's `resources` must list, and it is independent of the table name. The consumer sets `resource: "time_off_request"` (and the matching names on its other deciders), and its covers limited to that resource then count. PermDock does not derive the name from the table: singular and plural forms, and names an app maps, cannot be guessed safely. Any cover counting would let a cover written for expenses decide leave. The docs now say that `resource` is compared with the cover's `resources` exactly as written.
- `permdock codemod manager-chain` keeps a hand-written walk that compares with `current_date` when `active` has no `endsOn`, or that does not read the `endsOn` column when it has one.

## Consequences

- **Changed output.** A `chain` decider with `active` writes different SQL. The `active` clause moves from the two steps of the recursive walk to the check after it. Those deciders now let the managers above an inactive manager decide. No other config changes byte for byte. Unit tests pin the 0.44.0 output of a decider without `chain`, of a `chain` decider without `active`, and of self-referencing managers with a status list.
- The walk no longer stops early at an inactive row, so it can visit up to `depth` rows past it. That is the same bound as a chain of active managers.
- The self-referencing `managers` helpers (`permdock_manages_row` and the managed row sets) and the user-edge walk still end at an inactive row. Changing them would change the SQL of existing configs and the `manager()` approvers, so it is left for its own decision.

## Alternatives considered

- **An option to choose between skipping and stopping.** No use was found for stopping, and an option would keep the gap as the easy default.
- **Reading `current_date`.** It depends on the session time zone, so the same row could count on one connection and not on another around midnight.
- **A list of resource names per decider, or a mapping from table to resource name.** `resource` already names the one value a cover must list. A list would let one decider accept covers written for another kind of request.
