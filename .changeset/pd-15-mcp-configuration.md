---
"permdock": minor
---

`permdock/mcp` takes a `configuration(authInfo)` option that limits one connection to a named list of tools, `{ name, tools, editTools? }`, the way Business Central's MCP configurations do. A guarded tool outside the list is hidden from `tools/list` and `search_operations`, and a call to it is denied with the new denial reason `not-in-configuration`, whose `detail` names the configuration. A listed write tool is denied the same way, with `editTools: false` in the detail, until the configuration sets `editTools: true`. A configuration only narrows what the caller's grants allow, and a resolver that throws denies every guarded tool. `DenialReason` gains `not-in-configuration`: a consumer with an exhaustive switch over the reasons, and PermDock Cloud, must handle it.
