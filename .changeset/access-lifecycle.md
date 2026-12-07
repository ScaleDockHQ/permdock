---
"permdock": minor
---

BREAKING: a check for a tenant in the principal's `suspendedIn` or `disabledIn` is denied with the new reason `suspended`, where it answered `no-membership` (or `no-grant` for a principal with no other membership). `DenialReason` and `AccessOutcome` each gain the member `suspended`, so an exhaustive `switch` over either stops compiling until it handles it, and `accessOutcome` answers `suspended` before `no-membership`. A granted decision does not change, a matching `deny` still answers `deny`, and RLS is unchanged. Snapshots carry `suspendedIn` and `disabledIn` on `subject.principal` as optional fields of `v: 3`, so the client answers the same reason.
