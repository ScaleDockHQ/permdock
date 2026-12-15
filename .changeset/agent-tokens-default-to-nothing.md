---
"permdock": minor
---

**Breaking:** an agent token says what it may do, or it may do nothing. An `act.kind: "agent"` level without `tools` has no tools, and one without `read_only: false` is read-only, in process and in the generated RLS. better-supabase 0.109.0 and later reads the same claims the same way, and is now the lowest supported version (`better-supabase >=0.109.0`).

| Token or actor                                    | Before                                       | Now                                                    |
| ------------------------------------------------- | -------------------------------------------- | ------------------------------------------------------ |
| Agent `act` without `tools`                       | Every tool                                   | No tool, denied with `agent-tool-not-delegated`        |
| Agent `act` without `read_only`                   | Writes                                       | Read-only, denied with `not-delegated`                 |
| `actor: { id, kind: "agent" }` built in your code | Every tool                                   | No tool                                                |
| `rls.readOnlyActors` not set                      | No policy, an `act` token writes as its user | On: one restrictive policy per table and write command |
| Impersonation token with `read_only: false`       | Writes                                       | Never writes                                           |
| `act` with a `kind` PermDock does not know        | Writes                                       | Never writes                                           |
| `read_only: "false"` (a string) in SQL            | Writes                                       | Read-only: only the JSON boolean counts                |

To upgrade:

1. Upgrade `better-supabase` to 0.109.0 or later and run `better-supabase upgrade`.
2. Mint agent tokens with both claims, for example `agentClaims(claims, { agent: "quotes-agent", tools: ["quotes.read"], readOnly: false })`. Tokens minted before the change keep working as read-only agents without tools.
3. Where your code builds the actor, add the list: `actor: { id, kind: "agent", tools }`. Pass `Object.keys(operations)` for an agent that may use every tool its user may.
4. Run `permdock generate` and `permdock supabase inspect --out`, then apply the new `permdock_actor_may_write()` and the `<table>_<command>_read_only_actors` policies as a migration. Existing rows do not change.
5. With `rls.helpersOnly`, run `permdock rls verify --introspect`: it names each hand-written write policy that does not call `permdock_actor_may_write()`.
6. If an impersonation token must write, set `rls.readOnlyActors: ["support"]`. Set `false` only when no `act` token reaches the Data API.
