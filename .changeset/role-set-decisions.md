---
"permdock": minor
---

`decideRoleSet(permdock, set)` and `decideRoleReplacement(permdock, replacement)` check a whole role change for a members table or a role picker. `decideRoleSet` takes every role the target holds afterwards; `decideRoleReplacement` swaps one held role (`from`) for another (`to`). Both run `decideRoleChange` once per revoke and per assign, check each assign against the roles the target holds afterwards so that swapping two `exclusiveWith` roles passes, and answer `granted` or `denied` with `assign`, `revoke`, `changes` and `denials`. `target.roles` is required and `holders` is keyed by role name. Malformed input denies with `validation`.
