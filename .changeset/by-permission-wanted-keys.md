---
"permdock": patch
---

`permitted_<scope>_ids_by_permission` and its `_for` forms read the grant keys of the asked permission first and look up only those keys for each membership, instead of listing every key of every role the caller holds. With large roles over many tenants, for example with custom roles enabled, a call is several times faster again; the answers are unchanged.
