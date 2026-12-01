---
"permdock": minor
---

`permdock/eve` adds `subscriptionFor`, which returns `onSubscribe` and `onEvent` for an eve 1.6 channel's `experimental.subscriptions`: it refuses `eve__subscribe` without the grant and drops a delivery once the subscriber loses it.
