---
"permdock": patch
---

When a role holds a plain allow and an allow with `approval` for the same permission, the plain allow now grants whatever the order of the two, on the server and from a snapshot. Before, the first one declared decided, so the outcome could be `approval-required`.
