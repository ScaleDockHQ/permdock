# 0110. An agent token has no tools and is read-only until it says otherwise, and better-supabase 0.109.0 is the floor

- Status: accepted
- Date: 2026-12-15
- Supersedes: [0107](./0107-better-supabase-0-107-0-floor-pin-and-release-age.md) (the floor and the pin)
- Amends: [0094](./0094-better-supabase-0-100-0-floor.md) (the floor version and the rule that sets it)
- Amended by: [0121](./0121-better-supabase-0-113-0-and-typegen-0-11-0-pins.md) (the catalog pin is 0.113.0, 2026-12-16), [0122](./0122-better-supabase-0-115-0-pin.md) (the catalog pin is 0.115.0, 2026-12-18), [0123](./0123-better-supabase-0-118-0-pin.md) (the peer floor and catalog pin are 0.118.0, 2026-12-19), [0124](./0124-better-supabase-0-121-0-pin-and-aligned-floors.md) (the peer floor and catalog pin are 0.121.0, 2026-12-21)

## Context

PermDock and better-supabase read the same `act` claim and must give the same answer. better-supabase 0.109.0 changed what a missing field of an agent level means: without `tools` the agent has no tools, and without `read_only: false` it is read-only. Its published `act-cases.json` moved to version 2 with those answers.

PermDock read the missing fields the other way: every tool, and writable. `permdock_actor_may_write()` and the `rls.readOnlyActors` policies refused an agent only with `read_only: true`, and the policies were off by default. A token the two libraries disagree on is refused by one and written by the other, so the looser reading decides. The pin was held at 0.108.0 so that `act-parity.test.ts` stayed green, which hid the difference from anyone who installed a newer better-supabase.

## Decision

- **`actorOf` reads an agent level without `tools` as `tools: []` and without `read_only` as `readOnly: true`.** A present but malformed value stays an invalid chain.
- **An `agent` actor that code builds needs its list too.** `permdock/agent`, the agent adapters and `permdock/mcp` deny every tool to an `agent` actor without `tools`.
- **`permdock_actor_may_write()` answers as better-supabase's `actor_may_write()`.** An agent and a support session write only with the JSON `read_only: false`, a support session also needs its `session_id`, and an impersonation or an unknown kind never writes.
- **`rls.readOnlyActors` is on by default.** The generated policies are the only check on a token that goes straight to the Data API. `false` turns them off.
- **The peer floor is `>=0.109.0`, `better-supabase-floor` aliases 0.109.0, and the catalog pins 0.111.0.** 0.111.0 is older than `minimumReleaseAge`, so it needs no exclude. The rule of 0094 gains a second half: the floor is the first release that accepts every field `authorizationProvider` emits and reads the shared claims the way PermDock does.
- **The act cases run in both places.** `tests/supabase/act-parity.test.ts` runs them through `actorOf`, and `tests/integration/src/act-parity.test.ts` through the generated function on Postgres.

## Consequences

- An agent token minted without the two claims stops calling tools and writing after the upgrade. The changeset lists the steps.
- Every Supabase project regenerates its RLS: each table and write command gains one restrictive policy.
- `authorizationProvider` adds `better_supabase.support_session_live()` to `actorMayWrite` when the app does not set `rls.supportSessions`, because the template replaces better-supabase's own check of the session.
- The next change of a default in better-supabase fails the two parity suites on the pin bump. The pin follows better-supabase instead of waiting for PermDock.

## Alternatives considered

- **Keep the loose defaults and warn.** A warning does not stop a write, and the two libraries would still disagree about the same token.
- **Keep `rls.readOnlyActors` off and document it.** An app that mints agent tokens would have to know about the option to be safe.
- **Refuse an agent token without the claims as an invalid chain.** better-supabase accepts it as an agent with nothing, so the actor would differ between the two audit logs.
