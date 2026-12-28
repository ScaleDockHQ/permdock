---
"permdock": patch
---

`permdock/ai-sdk`: `needsApproval(permission)` now denies a permission that `operations` binds to more than one tool, instead of deciding the call with the `data` resolver of the tool registered last; `toolApproval` decides those tools by name. The AI SDK adapter page and the agent skills now say what an unmapped tool gets (no development warning) and how a `WorkflowAgent` resumes an approved call.

`permdock/openai`: `needsApproval(permission)` now pauses the run for a permission that `operations` binds to more than one tool, and `resolveInterruptions` decides the call by its tool name. Before, the tool registered last decided, so a denied call could run.
