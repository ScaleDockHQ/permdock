---
"permdock": patch
---

`instanceCache.evict` drops a first build still in flight, and the better-supabase version cache adapter does not seed a read that an evict overtook.
