---
"permdock": minor
---

A refused tool call in `permdock/mcp` and `permdock/webmcp` answers with Problem Details (RFC 9457). `structuredContent` now has the `type`, `title`, `status` and `detail` an HTTP adapter sends for the same decision, such as `https://permdock.com/problems/denied` with 403. The members it already had (`outcome`, `permission`, `resource`, `denials`, `alternatives`, `token`) stay.
