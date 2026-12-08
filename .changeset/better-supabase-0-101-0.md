---
"permdock": patch
---

The repository now builds and tests on better-supabase 0.101.0; the peer floor stays 0.87.0. If you take permdock 0.43 and better-supabase 0.101.0 together, first add an index that leads with the tenant column to every app table that a generated policy covers (better-supabase doctor BS247 names the ones without it). Then run `better-supabase upgrade`, the declarative schema sync and `better-supabase add --adopt`, and rewrite your own `column in (select permdock.<helper>(...))` policies as `column = any(array(select permdock.<helper>(...)))`. better-supabase doctor BS246 reports the old form. No PermDock option changes: `tenant_ids_with` still calls PermDock's `permitted_<root>_ids_by_permission`. The Upgrade to 0.43 guide lists the steps.
