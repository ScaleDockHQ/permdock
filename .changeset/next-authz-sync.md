---
"permdock": minor
---

`permdock/next/client` adds `useAuthzSync({ on, refresh, version })`. When a refresh trigger fires it refreshes the provider's store and then calls `router.refresh()` once inside a transition, so Server Components and the private snapshot follow a role change. It also catches up when Next.js shows a route it had kept hidden and when the tab becomes visible.
