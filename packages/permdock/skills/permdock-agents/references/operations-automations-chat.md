# Operations, automations and chat

One operation table feeds agent tools, automations and chat commands. `permdock/agent`, `permdock/workflow` and `permdock/chat` are the runtime-neutral contracts; `permdock/ai-sdk`, `permdock/openai`, `permdock/claude-agent`, `permdock/eve`, `permdock/workflow-sdk` and `permdock/chat-sdk` implement them for one runtime.

## Operations: `defineOperations` from `permdock`

```ts
import { defineOperations } from "permdock";

export const operations = defineOperations(permissions, {
  send_invoice: {
    permission: permissions.billing.invoice.submit,
    data: (input: { id: string }) => db.invoice.find(input.id),
    meta: {
      risk: "high",
      effects: ["send", "external"],
      title: "Send invoice",
    },
  },
  list_invoices: {
    permission: permissions.billing.invoice.read,
    results: permissions.billing.invoice.read,
  },
});
```

It returns a frozen `OperationMap`; each entry is a frozen `Operation` `{ name, permission, data?, results?, meta }`.

| Field        | Meaning                                                               |
| ------------ | --------------------------------------------------------------------- |
| `permission` | The leaf a caller must hold to run the operation                      |
| `data`       | Loads the row the check runs on from the input                        |
| `results`    | The leaf each result row is filtered by                               |
| `meta`       | Labels a host and an approver read, `{}` when absent; it never grants |

- `risk` is one of `low`, `medium`, `high`, `critical`. `effects` lists distinct values of `read`, `write`, `delete`, `send`, `spend`, `external`.
- `meta` also takes `title`, `description`, `reversible`, `undoWindow` (seconds, never with `reversible: false`), `explanation` (`{ intent?, impact?, data?, rollback? }`), `tags` and `x`. Any other key throws.
- `effects` is a closed list. Put an app-specific class in `tags` (`["finance", "pii"]`); an approval policy may match `risk`, `effects` or `tags`. Never add a value to `effects`.
- A name is 1 to 128 of `A-Z a-z 0-9 _ . -` (the MCP tool-name characters), so it works as a tool name unchanged. Names that differ only in case throw.
- `defineOperations` also throws for a `permission` or `results` outside `permissions` and for a `data` that is not a function.
- The row `data` returns is validated against the resource schema like any request-derived data. Parse the input before loading.
- With `operations: "./src/operations.ts"` in `permdock.config.ts`, `permdock collect` writes the map to the catalog, and doctor PD067 reports a key the permissions module does not declare.

Every agent adapter takes this map as `operations` ([operations](https://permdock.com/docs/concepts/operations)).

### Deciding a plan

```ts
import { decidePlan } from "permdock";

const plan = await decidePlan(permdock, operations, [
  { operation: "list_invoices" },
  { operation: "send_invoice", input: { id: "inv_1" } },
]);
// plan.outcome: the worst of the steps; plan.steps[i].decision: one Decision per call
```

- Use it to show or refuse an agent's plan before the loop runs. It simulates: no `limit` is consumed, no approval is requested, and every step is decided against the current rows, not the rows an earlier step would leave.
- A name the map does not hold is `denied` with `undocumented`; a `data` loader that throws or finds no row is `denied` with `validation`.
- Each step that needs approval gets its own token when it runs. One approval that covers several calls is not supported.
- Still decide every call when it runs. A granted plan is not a grant.

## Agent contract: `permdock/agent`

`permdock/ai-sdk`, `permdock/openai`, `permdock/claude-agent` and `permdock/eve` build on this contract and return its members next to their runtime hooks. Use `permdock/agent` directly for a runtime PermDock has no adapter for.

```ts
import { createPermDock } from "permdock/agent";

const agent = createPermDock(policy, {
  subject: (ctx: Context) => ctx.user,
  // An agent without `tools` calls no tool.
  actor: (ctx) => ({ id: ctx.agentId, kind: "agent", tools: ctx.tools }),
  delegation: (ctx) => ({ scopes: ctx.scopes }),
  operations,
  models: {
    "openai/gpt-5.2": permissions.model.frontier,
    "openai/gpt-5.2-mini": permissions.model.standard,
  },
  store, // ApprovalStore, for approval-required operations
});
```

| Member                                           | What it does                                                                                                                                                                   |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `decideOperation(name, input, ctx)`              | Loads the row through `data`, validates, decides and resumes an approval; never throws                                                                                         |
| `allowedOperations(ctx)`                         | Names the subject could be granted for some row: a listing hint for the tool list, never a decision                                                                            |
| `operationCatalog(ctx)`                          | Every operation in map order with `outcome` (`granted`, `denied`, `approval-required`), `reason?` and one `fingerprint` over the list; a listing, never a decision             |
| `forInstance(permdock)`                          | The same adapter bound to an instance the request already built; `subject`, `actor`, `delegation` and `tenant` do not run, and an instance of another policy denies every call |
| `decideModel(id, ctx)`                           | The decision for one model; a model `models` does not name is denied                                                                                                           |
| `permittedModels(ctx)`                           | Granted model ids in declaration order                                                                                                                                         |
| `filterResults(name, rows, ctx)`                 | Keeps the rows the subject may see by the operation's `results`; rows unchanged without `results`; none for an unknown name                                                    |
| `gatewayOptions(ctx)`                            | `providerOptions.gateway` for the Vercel AI Gateway: principal id as `user`, `tenant:<id>` and `actor:<kind>` as `tags`                                                        |
| `getPermDock(ctx)`, `tokenFor(name, input, ctx)` | The instance for a context, and the approval token a call would park under                                                                                                     |

An operation `operations` does not name is denied unless `unmapped: 'allow'`. `gatewayOptions` carries identifiers only, never a decision. Use `filterResults` on search and list tools whose backend does not filter by subject.

To keep a provider's prompt cache warm, send the model every tool on every turn and read `operationCatalog(ctx)` for what to show as available; `decideOperation` still decides each call, and a `granted` entry can be denied for the row the model picks. It opens no approval request, counts no limit and writes no decision event. When an operation's input does not name everything a reviewer approves (a recipient list loaded later, a computed total), pass `fingerprint: ({ operation, input, data, context }) => string` so the approval is bound to that value; a changed value asks again.

Agent records and runs:

- `agents` takes an `AgentSource`. A record is `{ id, owner, principals?, status, delegation?, models? }`: `principals` is the access list of people besides `owner` who may start or continue a run, and `status` is `'active'`, `'suspended'` or `'archived'` (final; keep the record so logs stay readable). `mayRunAgent(record, principalId)` answers the same rule for the app's screens.
- `run: (ctx) => ({ requestedBy, continuedBy? })` reads the app's run state. A run is decided with the grants of `continuedBy` when a person answered an intervention, else of `requestedBy`, met with the agent's template; the subject must be that person, or every decision denies with `no-delegation`. Decision events carry the pair as `subject.actor.run`.
- `markHiddenFields(permdock, permission, row)` (also re-exported from `permdock/mcp`, `permdock/ai-sdk` and `permdock/workflow`, alongside `HIDDEN_FIELD` and `isHiddenField`) returns the row with each field a field-level grant hides set to `{ hidden: true }`, or `null` for a row the subject may not read. Use it on read tools, so the model says a field was withheld instead of empty.

Test an implementation with `testAgentRuntime({ name, mount, skip? })` from `permdock/testing`. `mount(domain)` returns `{ agent, close? }`, an `AgentPermDock` built from `domain.subject`, `domain.operations`, `domain.models` and `domain.store` ([agents](https://permdock.com/docs/concepts/agents), [testing](https://permdock.com/docs/adapters/testing)).

## Automations: `permdock/workflow`

A run acts as the automation's principal with live rights, narrowed to the automation's operations and to any policy delegation to `actor('automation')`. The trigger only needs the automation's `run` permission to start a run; it is recorded in `subject.context.trigger` and lends the run nothing.

### Publish

```ts
import { decideAutomation } from "permdock";
const decision = await decideAutomation(permdock, {
  id: "weekly-overdue",
  version: 1,
  operations: [operations.read_invoice, operations.send_invoice],
  run: permissions.report.run,
  name: "Overdue invoices",
});
if (decision.outcome === "granted") await automations.save(decision.automation);
```

`decideAutomation` checks that the publisher may use each operation's permission in the tenant, and returns an `Automation` record. A link, feed, contact, API key or run-ticket subject cannot publish.

| `mode`                | The run acts as                                                                                                                                                |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `publisher` (default) | The publisher, with their rights as of each run                                                                                                                |
| `service`             | A `kind: 'service'` principal holding `roles` in `tenant`, capped at what the publisher could assign                                                           |
| `system`              | A `kind: 'service'` principal holding `roles` narrowed to `operations` with no live publisher check; requires `systemAutomations: true` on `permdock/workflow` |

Bump `version` on every edit: a run ticket for another version is refused. `AutomationSource` is the live record store, read on every run; `memoryAutomationSource` is the in-process default.

### Run

```ts
import { createPermDock, pollingApprovalWaiter } from "permdock/workflow";

const workflow = createPermDock(policy, {
  signer, // TokenSigner for run tickets
  verifier, // TokenVerifier for run tickets
  principals, // PrincipalSource, read live on every step
  automations, // AutomationSource
  store: store,
  waiter: pollingApprovalWaiter({ store }),
  sink,
});

const started = await workflow.start("weekly-overdue", {
  caller: permdock,
  trigger: event,
});
// pass started.ticket as the job payload; in each step:
const run = await workflow.getPermDock(ticket);
run.can(permissions.invoice.send, invoice);
```

- `start(id, { caller, trigger })` reads the live automation, checks the caller's `run` permission and signs a run ticket (`vnd.permdock.run+jwt`, 24 hours by default). Without `caller`, only server code starts it.
- `start(id, { resource: { type, id } })` binds the run to one record: its permissions on `type` go into an `authorization_details` entry with `identifier: id`, so they hold on that row only; a type none of its permissions is on denies the start.
- `getPermDock(ticket)` rebuilds the run on every step. A new version, a revoked automation or a publisher who is gone gives an instance that denies everything.
- `awaitApproval(ticket, permission, row)` decides, parks on the `waiter` while `approval-required`, then decides again with the token against the publisher's rights as of then.
- `openApproval(ticket, permission, row)` and `resumeApproval(ticket, permission, token, row)` are the two halves, for runners that wait outside the call. A request still pending denies with reason `approval`.
- `pollingApprovalWaiter({ store, interval })` polls every `interval` milliseconds (5,000 by default).

An agent that runs for a signed-in person in a worker uses the same factory without `automations`:

```ts
const started = await workflow.startRun({
  subject: permdock.subject, // the signed-in person; never from the job payload
  actor: { id: "inbox-triage", kind: "agent", tools: ["send_invoice"] },
  delegation: { scopes: [permissions.invoice.send.scope] },
  ttl: 3600,
});
// pass started.ticket as the job payload; in each step:
const verdict = await workflow.decideStep(
  ticket,
  operations.send_invoice,
  { id },
  { stepId }, // from the runner: the same on a retry, another for another step
);
```

- `startRun` never throws; invalid input is `{ outcome: 'denied', denials }`. The ticket names the person, the agent, the delegation and the agent's `tools`, and carries no grant.
- `decideStep` never throws and answers plain JSON: `granted`, `approval-required` with `token`, or `denied` with `reason`. It reads the person's rights live, so a demotion denies the next step.
- An approval is spent once per `stepId`: a retry of the step that spent it is granted again, and another step or run is denied. Pass a shared `steps` store (`StepStore`) when steps run in more than one process. Never take `stepId` from model output, and never reuse one id for every step.
- Limits count every `decideStep` call. Keep `ttl` short and pass `runs` to end a cancelled run before its ticket expires.

For Trigger.dev, Inngest, Temporal, Vercel Queues and pgmq: call `start` where the trigger arrives, pass the ticket as the payload, call `getPermDock(ticket)` at the top of each step, `openApproval` before the wait and `resumeApproval` after it. A wake-up carries no verdict ([automations](https://permdock.com/docs/concepts/automations)).

### Workflow SDK: `permdock/workflow-sdk`

```ts
import {
  authorizeHook,
  startAutomation,
  workflowSdkWaiter,
} from "permdock/workflow-sdk";
import { createHook, sleep } from "workflow";
import { resumeHook, start } from "workflow/api";

const waiter = workflowSdkWaiter({ createHook, resumeHook, sleep });

const started = await startAutomation(
  workflow,
  start,
  sendOverdue,
  "weekly-overdue",
  [invoiceId],
  { caller: permdock, trigger: event },
);
```

- `startAutomation(workflow, start, fn, id, args, options)` starts the Workflow SDK run with the ticket as the first argument only when `workflow.start` is granted.
- `waiter.wait(token)` parks inside the `"use workflow"` function; `openApproval` and `resumeApproval` run as `"use step"` functions around it. The approver handler calls `waiter.wake(token)` after `resolveApproval`.
- `authorizeHook(resumeHook, caller, permission, row, token, payload)` resumes any other hook only when `caller.decide(permission, row)` is granted. A hook token alone is not an identity ([Workflow SDK adapter](https://permdock.com/docs/adapters/workflow-sdk)).

## Chat: `permdock/chat`

A chat command runs an operation as the principal the verified chat author links to.

```ts
import { createPermDock } from "permdock/chat";

const chatPermDock = createPermDock(policy, {
  principals,
  memberships,
  store: store,
});

const pay = chatPermDock.protect(
  operations["invoice.pay"],
  async ({ input }) => {
    await invoices.pay(input.id);
    return `Paid ${input.id}.`;
  },
);

const result = await pay(author, { id: "inv_42" });
```

- A `ChatAuthor` is `{ provider, userId, workspace? }`, built only from an event whose platform signature the transport verified.
- `subjectFromChat(author, { principals })` resolves it through `principals.principalByIdentity({ kind: 'chat', provider, value: userId, workspace })`. A missing, malformed or unlinked author is anonymous, so every check denies with `anonymous`. It never throws.
- The identity link is app data, written when a signed-in user connects their chat account. `memoryPrincipalSource({ principals, identities })` holds links in process.
- `protect(operation, handler)` resolves `granted` with the handler's `value`, `denied` with the decision, or `approval-required` with an `ApprovalPrompt` (`null` without `approvals`). An approved request runs the handler once.
- `resolveAction(author, { approval, status, note? })` applies `approved` or `rejected` as the clicking author through `resolveApproval`. The button carries the request id, never the token. The requester never approves their own request ([chat](https://permdock.com/docs/concepts/chat)).

### Chat SDK: `permdock/chat-sdk`

`chat` here is the Chat SDK `Chat` instance.

```ts
import {
  approvalActions,
  approvalCard,
  chatSdkAuthor,
} from "permdock/chat-sdk";

chat.onNewMention(async (thread, message) => {
  const author = chatSdkAuthor(message.author, thread.adapter, {
    workspace: "T0ACME",
  });
  const result = await pay(author, { id: "inv_42" });
  await thread.post(
    result.outcome === "granted" ? result.value : "Not allowed.",
  );
});

const actions = approvalActions(chatPermDock, { workspace: "T0ACME" });
chat.onAction([...actions.actionIds], actions.onAction);
```

- `chatSdkAuthor(user, adapter, { workspace? })` reads only `userId`, never the email or display name, and returns `null` for a bot, the bot itself or the platform.
- `approvalCard(prompt, { approvalUrl, buttons? })` renders the prompt with a Review link and Approve and Reject buttons; `buttons: false` leaves only the link.
- `approvalActions(chatPermDock, { workspace?, onResult? })` routes the clicks to `resolveAction` ([Chat SDK adapter](https://permdock.com/docs/adapters/chat-sdk)).
