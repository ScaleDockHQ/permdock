---
"permdock": minor
---

`permdock`: an approval token now covers the operation's name when a call names an operation, so an approval for one tool never resumes another tool on the same permission. Agent approvals pending at the upgrade no longer resume and expire; ask again. An approval policy's `risk` also takes `{ min: 'high' }` for that level and above, and a decision event carries `toolCall` (`operation`, `tool`, `toolCallId`, `runId`) when `DecideOptions.toolCall` is passed.

`permdock/agent`, `permdock/ai-sdk`, `permdock/openai`, `permdock/claude-agent`, `permdock/eve`: `operationCatalog(context)` lists every operation in map order with its verdict, a reason and one fingerprint, for a fixed tool list that keeps a prompt cache warm. `forInstance(permdock)` binds the adapter to an instance the request already built, the `fingerprint` option binds an approval to a value the application computes, and each adapter fills `toolCall` on its decision events.

`permdock/ai-sdk`: pass `permdockStep` in `runtimeContext` to name one `generate()` call; a `WorkflowAgent` then resumes an approved call of a tool without `needsApproval`, and a second `generate()` under another id stays denied. The `steps` option takes a shared `StepStore`.

`permdock/openai`: `needsApproval` now pauses a call of a tool an `agent` actor's `tools` list does not name, and `resolveInterruptions` rejects it.

`permdock/workflow`: `startRun({ subject, actor, delegation, run?, ttl? })` signs a run ticket for a person and an agent, and `decideStep(ticket, operation, input, { stepId })` decides one step on live grants and spends an approval once per step id. `automations` is now optional, for an adapter that only runs agents.

`permdock/approvals`: `resolveApprovals(store, tokens, verdict)` resolves several pending requests with one verdict and answers one result per token; every request stays its own record. `StepStore`, `memoryStepStore` and the `step` option of `resumeDecision` let a retried step resume the approval it already spent.

`permdock/server`: a run ticket takes an optional `run` claim (`{ requested_by, continued_by? }`), which becomes `actor.run`, and an `agent` actor rebuilt from a ticket takes `binding.tools` as its tool list.

`permdock/otel`: the span sets `permdock.operation` and `permdock.run.id`, and takes `gen_ai.tool.name` and `gen_ai.tool.call.id` from the event's `toolCall` before the parent span.

`permdock/testing`: `testStepStore` checks a `StepStore`.

Wire formats, for PermDock Cloud: `decision-event-v1` gains the optional `toolCall` object, `run-v1` gains the optional `run` claim, approval policy entries accept `risk: { min }`, and the token of a call that names an operation has a new value. All four keep their major.
