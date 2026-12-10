---
"permdock": minor
---

`relation(resource, name, { through, at })` holds a relation when its window covered the checked row's timestamp field instead of the current time, so a portal contact can read the work orders opened while their customer owned an asset. Edge relations accept `startsAt` next to `expiresAt`. The RLS generator writes `permitted_<resource>_ids_at(p_relation, p_at)` for these grants.
