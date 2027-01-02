# 0128. `topicPolicy` takes no extra condition; the app adds a restrictive policy

- Status: accepted
- Date: 2027-01-02

## Context

`topicPolicy` checks a permission at a scope. A game also wants a live seat on the map before a member may join `world:{worldId}:{map}:down`. An `and` option holding SQL would put that condition in the generated policy.

## Decision

- `topicPolicy` gets no `and` option. The app writes `as restrictive` policies on `realtime.messages`, guarded by the topic's pattern so that other topics keep their own answer.
- The better-supabase page shows the `select` and `insert` policies. `apps/examples/vite-better-supabase` applies them.
- `tests/integration/src/better-supabase-topics.test.ts` runs the example's migrations on `supabase/postgres`: an owner, a player and an outsider, each with and without a seat, and an unrelated topic.

## Consequences

Postgres already combines a restrictive policy with the permissive ones by `and`, so nothing is missing without the option. A forgotten pattern guard fails closed: it refuses every other topic.

## Alternatives considered

- `and: "<sql>"` on `topicPolicy`: PermDock would emit SQL it cannot check, in a policy that reads as generated, and `bucketPolicy` would need the same.
- `and` inside better-supabase's `defineTopic`: possible upstream; the restrictive policy works on every release.
