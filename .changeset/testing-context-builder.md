---
"permdock": minor
---

`permdock/testing` adds `testContext(policy, { seeds })`, which builds real PermDock instances for a unit test with `as(user, { tenant })` and `anonymous()`, answering memberships and custom roles from the seeds or from an explicit user, so a test no longer mocks the module that calls PermDock. `permdock doctor` PD121 and `codemod config --prune` also find a restated `rls.memberships` scope when another membership source has no table form.
