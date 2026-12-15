# 0107. better-supabase 0.107.0 is the peer floor and the catalog pin, and skips the release age

- Status: superseded by [0110](./0110-agent-tokens-default-to-no-tools-and-read-only.md)
- Date: 2026-12-10
- Supersedes: [0105](./0105-better-supabase-0-104-0-floor-pin-and-release-age.md) and [0106](./0106-better-supabase-0-105-0-pin-and-release-age.md)
- Amends: [0094](./0094-better-supabase-0-100-0-floor.md) (the floor version; the rule that sets it stays)

## Context

better-supabase 0.107.0 adds four fields to the authorization provider that answer what PermDock already generates in SQL:

- **`fieldWrites`.** A table whose writes the provider guards per column, with those columns and the `42501` hint. A block skips its own guard for such a table. PermDock's `rls.fieldWrites` writes `permdock_<table>_field_writes` triggers that raise `field-not-writable`.
- **`fieldViews`.** The masked read view of a table. better-supabase's `providerReads` plugin reads the table through it. PermDock's `rls.fields` writes `<table>_visible`.
- **`readLogged`.** A table whose reads go through a `security definer` function that checks the grant, requires a purpose and logs one row per record. PermDock writes `permdock_read_<resource>(p_permission, p_ids, p_purpose)` for a resource that declares `audit: { reads: 'logged' }`, with the argument names and the `purpose` hint better-supabase defaults to.
- **`functions.tenantsWithPlan`.** The tenants on a plan, as a set, for `plan=` access tags and block plan gates. PermDock's `rls.plans` writes `tenants_with_plan(p_plan)`.

The config schema of 0.106.0 and older rejects an unknown provider field, so a provider that emits any of them fails `better-supabase` commands on those versions. Decision 0094 sets the floor at the first release that accepts every field `authorizationProvider` emits.

## Decision

- **`permdock supabase inspect` writes `rls.fieldWrites`, `rls.fieldViews` and `rls.loggedReads`** to the manifest, compiled from the policy and config the way `permdock generate` compiles them. They are optional fields within the v2 manifest.
- **`authorizationProvider` fills `fieldWrites`, `fieldViews` and `readLogged`** from those entries, keyed by `schema.table`, and **`functions.tenantsWithPlan`** from `rls.plans` when the tenant scope is the root scope. A logged resource with more than one read permission is left out of `readLogged` and named in `problems`, because better-supabase sends every read with the entry's one key.
- **The peer floor moves to `>=0.107.0`, and `better-supabase-floor` aliases 0.107.0**, under the rule of decision 0094.
- **The catalog pins better-supabase 0.107.0.** `minimumReleaseAgeExclude` lists `better-supabase@0.107.0` only; the 0.104.0 and 0.105.0 entries go because the lockfile no longer resolves them. `minimumReleaseAge` stays at 1440.

## Consequences

- Remove the `better-supabase@0.107.0` exclude after 2026-12-11 08:24 UTC (published 2026-12-10 08:23 UTC).
- An app on better-supabase 0.104.0 to 0.106.0 upgrades to 0.107.0 with this PermDock release. The example ran `better-supabase upgrade`, which moved the invitations, impersonation, organizations, teams, approvals, access-requests and automations modules, and added the schema migration and the automations data migration that `better-supabase add --adopt` wrote.
- An app that sets `rls.fieldWrites`, `rls.fields`, `rls.plans` or a logged resource regenerates `permdock.manifest.json` with `permdock supabase inspect --out`. better-supabase then reads those tables through the view or function, and its blocks skip the column guards the trigger already runs.

## Alternatives considered

- **Emit the fields only when the installed better-supabase accepts them.** The provider is plain data and is used outside Node, so it does not read the installed version (as in 0105).
- **Wait for the 24-hour age.** The fields would wait a day for no change in what they say.
