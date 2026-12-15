---
"permdock": patch
---

`connectSource` in `permdock/react-native` now keeps the current snapshot when the source answers a value that is neither a snapshot nor a compact JWS, as it already did for a read that throws or rejects. Before, such a value moved the store to `server-only`, so every check denied until the next good read.
