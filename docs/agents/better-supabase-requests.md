# better-supabase requests

Requests for the better-supabase repository that a PermDock change waits on. Each entry is written to be pasted as an agent prompt in that repository.

## `tools` and `readOnly` on `AuthorizationActor`

Status: closed in better-supabase 0.112.0 (better-supabase #1440). Checked on 0.113.0: `tests/integration/src/better-supabase-agent-tools.test.ts` hides a write tool from a run without `write: true`.

Needs: nothing. `actLevelOf` in `src/better-supabase/authorizer.ts` reads both fields. Releases from the 0.109.0 peer floor to 0.111.0 do not send them, so there `authorizer` gives an in-app agent every permission the policy delegates to `actor("agent")`, also on a read-only run.

```text
`AuthorizationActor` (the `context.actor` of an authorization request) has `kind`, `id`, `clientId` and `chain`. `createAgentRuntime` and `agentPermittedTools` (src/ai-sdk/agents/authorization.ts) build it from `run.actor`, which drops what `agentRunContext` put on `run.act`: the delegated `tools` and `readOnly`. An authorization provider therefore cannot tell a read-only run from one the user allowed to write, and has to guess.

Add two optional fields to `AuthorizationActor`, set for `kind: "agent"`: `tools?: readonly string[]` and `readOnly?: boolean`. Fill them from `run.act` in `authorizedToolOutcome` and `agentPermittedTools`, and from the `act` level in `authorizationActorOf(claims)`, with the same defaults as `actorOf`: no `tools` claim is `[]`, no `read_only` is `true`. Extend the recorded requests of `testAuthorizer` with an agent actor that is read-only.
```

## BS428 and BS429 read the policies the database stores

Status: closed in better-supabase 0.102.0 (better-supabase #1286). The reply: BS428 already accepted `::text`, `::pg_catalog.text` and `::character varying` on main, and the remaining gap was permission literals in parentheses and with chained casts. Checked on 0.102.0 against the next-better-supabase stack: 0.100.0 reports BS428 on `quote_overviews`, whose policy passes `'quotes.list'::text`, and 0.102.0 reports no BS428 finding, so the example no longer ignores the rule (decision 0100).

Needs: nothing from PermDock. Found by `node scripts/reference-app-dry-run.ts --stack` on a copy of the reference app with better-supabase 0.85.0: BS428 reports `its select policies check []` for every `tenant` table, though `pg_policies.qual` holds `permdock.permitted_organization_ids_by_permission('asset.read'::text)`.

```text
Doctor BS428 (table-shares.ts) and anything else that calls providerCalls() match the provider's `idsWith` template against `pg_policies.qual`. Postgres stores a text literal passed to a text parameter as `'asset.read'::text`, so `templatePattern` for `permdock.permitted_{scope}_ids_by_permission({permission})` never matches a live policy: after `'asset.read'` the pattern expects `)`, and finds `::text`.

Fix providerCalls so `{permission}` accepts an optional `::text` (also `::pg_catalog.text` and `::character varying`) after the closing quote, and a doubled-paren form `(('asset.read'::text))`. Add a test that introspects a policy created as `using (organization_id in (select permdock.permitted_organization_ids_by_permission('asset.read')))` through pg_policies and expects checked = [asset.read].

Doctor BS428 then reports no `tenant` table: with the cast removed, every one matches its `permissions`.
```
