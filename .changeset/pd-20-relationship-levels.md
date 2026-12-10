---
"permdock": minor
---

New `relationshipLevels` and `relationshipGrants` build a resource's `levels` from how a record's owner relates to the viewer (peer, manager, subordinate, team, department, branch, company) and turn a none, read or full access table into custom-role grants. Levels that read the manager chain now get their graph helpers and closure table in generated RLS.
