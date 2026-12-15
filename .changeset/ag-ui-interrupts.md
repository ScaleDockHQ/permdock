---
"permdock": minor
---

`permdock/ag-ui` connects an approval to an AG-UI 1.0 run. `approvalInterrupt` and `interruptedRun` end the run with an interrupt, and `resumeInterrupts` reads the client's answers when the run resumes. An answer counts only as the signed-in requester's own confirmation; an approval that needs somebody else stays pending. A no always stops the call, also when somebody else approved it.
