# `@permdock/example-ag-ui`

An AG-UI 1.0 run that stops for approval with `permdock/ag-ui`. `pnpm start` listens on `127.0.0.1:3482`.

- `GET /health`
- `POST /agent` takes a `RunAgentInput` and streams AG-UI events. The run deletes post `p1`, which needs the author's confirmation, so the first run ends with an interrupt. Send the interrupt's id back in `resume` with `{ "approved": true }` to finish.

```ts
import {
  approvalInterrupt,
  interruptedRun,
  resumeInterrupts,
} from "permdock/ag-ui";
```
