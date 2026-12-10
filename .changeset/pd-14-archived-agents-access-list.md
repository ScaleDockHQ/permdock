---
"permdock": minor
---

An `AgentRecord` can be `status: 'archived'`, a final state that denies every decision while the record and its logs stay readable, and can carry `principals`, the agent's access list: the people besides `owner` who may start or continue its runs. `mayRunAgent(record, principalId)` from `permdock/agent` answers the same rule for an application's own screens. Code that switches over `AgentRecord['status']` needs a case for `'archived'`.
