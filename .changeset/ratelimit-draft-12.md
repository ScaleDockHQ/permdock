---
"permdock": minor
---

**Breaking:** the `RateLimit` field of a `429` follows draft-ietf-httpapi-ratelimit-headers-12, which renames both of its parameters. A client that reads them changes the names. `Retry-After` and `RateLimit-Policy` are the same as before.

| Before (`"member";r=0;t=3600`) | After (`"member";a=0;w=3600`) |
| ------------------------------ | ----------------------------- |
| `r`, the remaining units       | `a`, the available quota      |
| `t`, the seconds until a reset | `w`, the effective window     |

Two roles whose names differ only in case are one policy, because the draft compares names without case.

`testCloudApi` asks a PermDock Cloud implementation for the same names, and accepts a policy name written as a token.
