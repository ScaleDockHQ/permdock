---
"permdock": minor
---

**Breaking:** `authorizer` from `permdock/better-supabase` decides an agent run inside the app as the agent, not as its user alone. better-supabase names the agent in `context.actor` when the session's own claims hold no `act` (`createAgentRuntime`, `agentPermittedTools`). PermDock now makes it the subject's actor: the check is limited to what the policy delegates to `actor("agent")`, the approval request is bound to the agent, and the decision event names it.

A request whose subject has type `agent` is denied. better-supabase 0.109.0 and later always sends the principal as the subject.

To upgrade, delegate what an in-app agent may use. Without a delegation every check of the run denies with `no-delegation`:

```ts
delegations: [
  { from: roles.member, to: actor("agent"), permissions: [permissions.quotes.read] },
],
```

An approval that such a run filed before the upgrade is bound to the user, so the agent files a new one.
