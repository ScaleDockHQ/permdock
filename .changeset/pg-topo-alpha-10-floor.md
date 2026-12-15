---
"permdock": patch
---

The `@supabase/pg-topo` peer range now starts at 1.0.0-alpha.10, which treats a repeated `create schema if not exists` as one object and reads PostgreSQL 18 syntax, so `permdock doctor` PD125 no longer filters those repeats itself.
