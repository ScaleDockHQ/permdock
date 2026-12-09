---
"permdock": minor
---

PermDock now needs better-supabase 0.104.0 or later. `authorizationProvider` lists `permitted_<tenant>_ids` in better-supabase's new `tenantIdSets` field by default, so doctor BS213 counts a tenant column that a write policy checks with it as pinned. The helper never goes into `permissionFilters`. The `tenantIdSets: true` option is gone; it never shipped in a release. On 0.104.0, a catalog `answers` entry for a block's record type (`recordTypes.<type>.<action>`) or for the block (`blocks.<block>.<action>`) now changes the key that `can_subject` and the subject registry checks use. Run better-supabase doctor (BS251) before `better-supabase upgrade`. Doctor PD094 now tells an app on 0.104.0 or later to remove a repeated `blocks.<name>.permissions` entry of the approvals, custom-fields, pipelines, relations and subjects blocks.
