# 0105. better-supabase 0.104.0 is the peer floor and the catalog pin, and skips the release age

- Status: superseded by 0107
- Date: 2026-12-09
- Supersedes: [0103](./0103-better-supabase-0-103-0-pin-and-release-age.md)
- Amended by: [0106](./0106-better-supabase-0-105-0-pin-and-release-age.md) (the catalog pin is 0.105.0, 2026-12-09)
- Amends: [0094](./0094-better-supabase-0-100-0-floor.md) (the floor version; the rule that sets it stays)

## Context

better-supabase 0.104.0 reached npm at 06:46 UTC on 2026-12-09 (the registry's `time` entry for the version). Three of its changes concern PermDock:

- **`tenantIdSets` (better-supabase #1307).** A provider can list its tenant id-set helpers, which return every tenant where the caller holds a key, in a new `tenantIdSets` field. Doctor BS213 reads them as tenant pins. BS430 and BS428 ignore them, so a shared function that calls one is still refused. Before this field, PermDock's only way to make BS213 accept `permitted_<tenant>_ids` was to list it in `permissionFilters`, which BS430 trusts for shared tenant cache functions. That is why #484 put it behind an opt-in `tenantIdSets: true` option, which never shipped.
- **Record type keys (better-supabase #1307 and #1315).** The record types a block registers, such as `calendar_event`, take the provider's action keys, most specific first:
  1. the app's config;
  2. `actionKeys.recordTypes.<type>.<action>`;
  3. `actionKeys.blocks.<block>.<action>`;
  4. the block's default.

  Before 0.104.0 a provider's `recordTypes` entry for such a type was ignored, and so were its `blocks` entries in the subject registry checks.

- **The subject registry (the same changes).** The registry of the custom fields, subjects, relations, approvals and pipelines blocks now checks the provider's key. That is the fix `SUBJECT_REGISTRY_KEYS_FROM_PROVIDER` waited for.

The config schema of 0.100.0 to 0.103.0 rejects an unknown provider field, so a provider that emits `tenantIdSets` fails `better-supabase` commands on those versions. Decision 0094 sets the floor at the first release that accepts every field `authorizationProvider` emits.

## Decision

- **`authorizationProvider` fills `tenantIdSets` by default.** It lists `permitted_<tenant>_ids(p_grant)` with `args: "text"` and the id type from the manifest's helper, which lists only what `permdock generate` wrote. The `tenantIdSets: true` option is removed. The option and the library field had the same name, so the name now belongs to the library field alone. No id-set helper goes into `permissionFilters`.
- **The peer floor moves to `>=0.104.0`, and `better-supabase-floor` aliases 0.104.0**, under the rule of decision 0094. CI checks the provider against that version's config schema.
- **`SUBJECT_REGISTRY_KEYS_FROM_PROVIDER` is `"0.104.0"`.** From that version PD094 tells an app to remove a repeated `blocks.<name>.permissions` entry of the registry blocks. Below it, PD094 says to keep the entry.
- **The catalog pins better-supabase 0.104.0.** `minimumReleaseAgeExclude` lists `better-supabase@0.104.0` only. The `better-supabase@0.103.0` entry is gone because the lockfile no longer resolves 0.103.0. `minimumReleaseAge` stays at 1440.
- **Record type keys:** `authorizationProvider` fills `actionKeys` only from the catalog's `answers`, so it supplies no record type key of its own. No catalog in this repository answers a block record type, so no effective key here changes. An integration test renders the calendar and subjects blocks with a catalog in which:
  - `events.edit` answers `recordTypes.calendar_event.write`, and `agenda.write` answers `blocks.calendar.write`;
  - a holder of `events.edit` passes `can_subject('calendar_event', id, 'write')`;
  - a holder of `calendar.write` (the block's default) or of `agenda.write` alone is refused.

## Consequences

- Remove the better-supabase exclude 24 hours after 0.104.0's publish time, after 2026-12-10 06:46 UTC.
- An app on better-supabase 0.100.0 to 0.103.0 upgrades to 0.104.0 with this PermDock release.
- An app whose catalog answers `recordTypes.<type>.<action>` for a type a block registers, or `blocks.<block>.<action>` for such a block, finds that `can_subject` and the registry checks use the answering key on 0.104.0. Run better-supabase doctor (BS251 lists the functions whose key changes) before `better-supabase upgrade`.
- The example's doctor no longer ignores BS107, BS243 and BS601, which do not fire on 0.104.0.

## Alternatives considered

- **Keep the floor and keep `tenantIdSets` as an opt-in under `permissionFilters`.** BS430 would trust a helper that spans the caller's tenants.
- **Emit `tenantIdSets` only when the installed better-supabase is 0.104.0 or later.** The provider is plain data and is used outside Node, so it does not read the installed version.
