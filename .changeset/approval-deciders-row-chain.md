---
"permdock": minor
---

`rls.approvals.deciders` entries take `chain`, which walks the requester's own row up a self-referencing manager column and resolves each row to its user only at the end, so a requester or a manager in the middle of the chain without a user account no longer ends the walk. `depth` sets how many steps the walk goes, 8 by default and at most 32. Deciders without `chain` generate the same SQL as before. The docs now say that a cover counts for a decider only when it is for the decider's resource and the request's tenant.
