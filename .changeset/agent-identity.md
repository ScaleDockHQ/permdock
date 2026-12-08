---
"permdock": minor
---

BREAKING: `memoryLimitStore` keys now include the limit's `by` value, so in-memory limit counters reset once on upgrade.

BREAKING: a custom `LimitStore` must partition by the new `by`, `actorId` and `credentialId` fields of `LimitConsumeInput`. A store that ignores `by` fails two new `testLimitStore` checks.

Agents get an identity, a narrower delegation and their own budgets:

- `agents` on the agent adapters (`permdock/agent`, `ai-sdk`, `openai`, `claude-agent`, `eve`) takes an `AgentSource`. The run's actor is looked up by id on every instance: an unknown or suspended agent, or one another principal owns, is denied with `no-delegation`. The record's `delegation` caps the run's delegation and its `models` list narrows the model gate. `memoryAgentSource` is the in-process source and `testAgentSource` the conformance runner.
- `attenuate(parent, child)` returns the delegation both cover: it intersects `scopes`, `authorizationDetails` and `access` and extends `chain`.
- `untrusted` on the agent adapters says a run has read outside content. It sets `DecideOptions.untrusted`, an approval policy matches it with `untrusted: true`, and the decision event records it. PermDock inspects no prompts.
- `limit: { count, per, by }` counts per `'principal'` (the default), `'actor'` or `'credential'`. A limit by actor or credential denies with `limit-unavailable` when the call has none.
- `agentMemoryKey(subject)` in `permdock/agent` returns the partition key of an agent's memory, a digest over the principal, the tenant, the actor and what the delegation covers.
