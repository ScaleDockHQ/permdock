# 0103. better-supabase 0.103.0 is the catalog pin and skips the release age; the floor stays 0.100.0

- Status: superseded by 0105
- Date: 2026-12-09
- Amends: [0100](./0100-better-supabase-0-102-0-pin-and-release-age.md)

## Context

better-supabase 0.103.0 reached npm at 01:29 UTC on 2026-12-09 (the registry's `time` entry for the version), and PermDock's next release ships on it. Its organizations block refuses a client write that moves a membership to another user or organization, and any client membership insert unless the app names `permissions.insertMember` or `insertMemberPlatform` (better-supabase #1301). That is breaking for an app that seats members as a client. Every block action now reads its key from `blocks.<name>.permissions`, then the provider's `actionKeys`, then the block's own key (better-supabase #1293). Doctor BS213 counts a tenant column that every write policy checks against one of the provider's `permissionFilters` as pinned (better-supabase #1299). The release also adds webhook `endpointFields` with per-action keys, inventory, import and workflow options, and `database.sql.assumed`, which PermDock does not use.

## Decision

- The catalog pins better-supabase 0.103.0. Its peer ranges match 0.102.0, and it no longer depends on `jose`, which the example installs itself. No other pin moves.
- The peer floor stays `>=0.100.0` and `better-supabase-floor` keeps aliasing 0.100.0 (decision 0094). `authorizationProvider` emits no field that needs 0.103.0: `actionKeys` already carries any action a catalog `answers` entry names, including `blocks.organizations.insertMember` and the webhooks block's `create`, `update` and `delete`. Older versions ignore keys they do not check.
- `minimumReleaseAgeExclude` lists `better-supabase@0.103.0` only. The `better-supabase@0.102.0` entry is gone because the lockfile no longer resolves 0.102.0. `minimumReleaseAge` stays at 1440 and `trustPolicy` is unchanged.
- The example takes the organizations block's new identity checks through `better-supabase upgrade` and the migration `20261209013024_better_supabase_0_103.sql`. Its memberships stay service-only, so it names no insert key.
- An integration test runs a client insert into the app's memberships table with `assignmentGuard: "external"` and an insert key from `actionKeys`: better-supabase's trigger checks the key and the identity, and PermDock's `rls.assignments` trigger decides the role. better-supabase has no integration test for that path.

## Consequences

Remove the better-supabase exclude 24 hours after 0.103.0's publish time, after 2026-12-10 01:29 UTC.

An adopter on 0.103.0 whose clients insert memberships directly adds `answers: ["blocks.organizations.insertMember"]` to the action that allows it, or seats members through invitations or a `security definer` function.

## Alternatives considered

- Wait for the 24-hour age: the PermDock release the owner asked for would wait until 2026-12-10.
- Raise the floor to 0.103.0: the provider needs nothing 0.103.0 adds, so adopters on 0.100 to 0.102 would upgrade for no PermDock reason.
