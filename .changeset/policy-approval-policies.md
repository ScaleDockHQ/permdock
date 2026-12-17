---
"permdock": minor
---

`definePolicy` accepts code-defined `approvalPolicies` with `name`, `principals`, and `classes` (matching `ActionMeta.class` without requiring a named operation). Grants accept `exempt: [<name>]` for code policies only (listed by doctor `PD171`), and `Trace.approvalPolicies` names the policies that tightened a decision.
