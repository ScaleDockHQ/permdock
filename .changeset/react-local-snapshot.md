---
"permdock": minor
---

Export `localSnapshot`, `buildLocalSnapshot` and `parseLocalSnapshotManifest` from `permdock/react`, so an app with no server builds its snapshot from rows it reads under row security. `localSnapshot({ tenants: "all" })` lists every tenant the user belongs to, and `useTenant().switchTo` then needs no new read.
