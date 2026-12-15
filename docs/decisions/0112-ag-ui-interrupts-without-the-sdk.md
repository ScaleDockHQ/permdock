# 0112. `permdock/ag-ui` carries approvals only, and an answer on the stream is not an approval

- Status: accepted
- Date: 2026-12-15

## Context

AG-UI 1.0 defines an interrupt outcome and a resume input, so `approval-required` has a standard place in a chat UI. Two things were open: whether the entry guards tools like the other agent adapters, and what a client's answer is worth.

## Decision

- `permdock/ag-ui` exports `approvalInterrupt`, `interruptedRun` and `resumeInterrupts`. It has no `createPermDock`, because the backend already guards its tools through `permdock/ai-sdk`, `permdock/mcp` or another runtime adapter.
- An answer in `RunAgentInput.resume` resolves a request only as the authenticated caller, on the caller's own request, through the checks of `approvalsHandler`.
- The interrupt carries the request id and never the resume token.
- The event types are written in the entry. `@ag-ui/core` is not a peer; the published schema is a test fixture.

## Consequences

- A grant that needs another person waits: the approver uses the approval page, and the client starts a new run afterwards.
- `editedArgs` is ignored. Supporting it would need a new decision for the edited arguments.
- A new AG-UI version means a new fixture and a check of the three shapes.

## Alternatives considered

- **Let any signed-in user answer an interrupt.** The stream belongs to the requester, so an approver does not have the thread, and an id in a request body would reveal other people's requests.
- **Put the token in the interrupt.** The client would hold a value that resumes the call.
