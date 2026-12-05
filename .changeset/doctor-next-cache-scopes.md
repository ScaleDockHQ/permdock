---
"permdock": minor
---

`permdock doctor` adds four Next.js checks. PD141 warns for `requirePermission` in a layout, PD142 for a permission read inside `'use cache'` or `'use cache: remote'` with no version or fingerprint parameter, and PD144 for a private snapshot loader that sets no `cacheTag`. PD143 is an `info` finding for a project that gates pages and never calls `useAuthzSync`.
