# 0102. Approval deciders can walk a chain of rows, with a depth of up to 32

- Status: accepted
- Date: 2026-12-08
- Amended by: [0104](./0104-chain-deciders-pass-inactive-managers-and-read-end-dates.md) (an inactive manager passes the walk on, and `active` reads an end date, 2026-12-09)

## Context

`rls.approvals.deciders` answers whether the caller decides a request by walking the user edges of `rls.approvals.managers`. Both forms of `managers` reduce to one edge per user and manager, so a row without a user account has no edge. A request filed for an employee who has no login therefore has no deciders, and a manager without a login in the middle of the chain hides everyone above them. A differential run on a consumer's data, generated deciders against its hand-written ones for every user and request, found every difference to be of this kind: 23 of 479 leave checks and 45 of 454 timesheet checks, each a yes from the hand-written decider and a no from the generated one, with a requester who had no account. The walk also stops at 8 steps, the bound `manager()` approvers use, while that consumer walks 20.

## Decision

- A decider may set `chain: { table, id?, reportsTo, user, tenant?, active? }`. Its set form walks up from each request's requester row along `reportsTo` and resolves each row it passes to its user only at the end. A row without a user passes the walk on and decides nothing. `requester` must be the object form pointing at `chain.table`; PermDock does not guess the walk from `managers`.
- With `chain`, the single form calls the set form for its one id, so the two forms cannot disagree.
- `depth` sets the steps of the `chain` walk: 8 by default, at most 32. It needs `chain`, because the user-edge walk is `permdock_request_approver_ids`, which `manager()` approvers share.
- Covers, tenants, membership and the requester rule are the same as in the user-edge walk. A decider without `chain` writes the same SQL as before, byte for byte.

## Consequences

On 20,000 rows in chains of 25, a batch of 124 requests took 2.1 ms and 10,432 buffers at depth 8 and 4.5 ms and 24,426 buffers at depth 20, and one request about 0.5 ms either way (Postgres 17, local). The planner's estimate does not change with the depth. 32 bounds a mistyped depth.

The set form walks up once per request instead of down once from the caller. That costs more for large batches on deep chains, and it is what lets a row without an account sit anywhere in the chain.

## Alternatives considered

- Make the user-edge views keep rows without a user: an edge needs a user on both ends, and `permdock_request_approver_ids` answers in users, so a userless step would still end it.
- Raise `MAX_MANAGER_LEVELS`: it bounds `manager({ levels })` too, and the depth a consumer needs is a property of its own chain, so it belongs to the decider.
