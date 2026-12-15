---
"permdock": patch
---

`decide` no longer throws when it cannot read its input, on the server and from a snapshot. A row or `args` whose proxy or getter throws, or a value that is not a permission, now gives `denied` with reason `validation`, as `can` already answered `false`. An async or missing schema still throws `PermDockValidationError`, because it is a configuration error.
