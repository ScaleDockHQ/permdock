---
"permdock": minor
---

BREAKING: `CatalogFindingCode` gains `operation-reversibility-removed`, so an exhaustive `switch` over it needs a new case.

Operations describe themselves in more detail, reach MCP decisions and can be offered to a model as three discovery tools.

- **Operation meta.** `defineOperations` accepts `description`, `reversible`, `undoWindow` (seconds), `explanation` (`{ intent?, impact?, data?, rollback? }`), `tags` and `x` next to `risk`, `effects` and `title`. The `effects` list is unchanged: put an app-specific class in `tags`. The catalog (`catalog-v2.json`) lists the new fields as optional additions, with no version bump.
- **Approval policies.** An `ApprovalPolicy` entry may match `tags`, next to `risk` and `effects`.
- **Approval prompts.** `approvalPrompt` copies the operation's `description`, `reversible`, `undoWindow`, `explanation` and `tags`, and the `permdock/resend` email and the `permdock/chat-sdk` card show them.
- **Catalog findings.** `operationFindings` and `permdock diff` report `operation-reversibility-removed` when an operation stops being reversible.
- **`permdock/mcp`.** `createPermDock` takes `operations`, and a tool config may name `operation` in place of `permission`. The decision then carries the operation's name and meta, so an approval policy that matches `risk`, `effects` or `tags` applies to the MCP call, and `openWorldHint` follows the `external` effect.
- **Discovery tools.** `protectServer(server).registerOperationTools(tools)` in `permdock/mcp` registers `search_operations`, `describe_operation` and `call_operation`; `permdock/ai-sdk` returns the same three from `operationTools(context)` when `createPermDock` gets the `operationTools` option. Search and describe answer only the operations the caller may use, and `call_operation` is decided as a direct call of the operation it names, with argument validation and approvals.
- **`decidePlan(permdock, operations, calls)`.** Simulates a list of operation calls and resolves to one decision per step and the worst outcome overall. It consumes no limit and requests no approval; one approval that covers several calls is not supported.
