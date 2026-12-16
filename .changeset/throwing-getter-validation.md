---
"permdock": patch
---

Untrusted data whose getter or proxy throws while a sync schema reads it is now invalid data: `decide` denies with `validation` instead of throwing `PermDockValidationError` with `code: 'async-schema'`, and `can` answers `false` as before. Zod caused this by retrying a sync parse that throws on its async path. `async-schema` is kept for schemas that are really async.
