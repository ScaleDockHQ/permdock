---
"permdock": minor
---

`authorizationProvider` now fills better-supabase's `fieldWrites`, `fieldViews`, `readLogged` and `functions.tenantsWithPlan`, so better-supabase reads masked and logged tables through PermDock's views and functions, skips block column guards the field-write triggers already run, and gates `plan=` tags on PermDock's plans. `permdock supabase inspect` writes the `rls.fieldWrites`, `rls.fieldViews` and `rls.loggedReads` entries they come from; regenerate `permdock.manifest.json`. Breaking: the better-supabase peer floor is now 0.107.0.
