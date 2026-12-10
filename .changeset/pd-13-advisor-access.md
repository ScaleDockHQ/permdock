---
"permdock": minor
---

`advisorAccess` declares a role that a person of a firm (an accountant, an auditor) holds in a client tenant only through a membership of the advisor kind, which holds only advisor roles, needs `expiresAt` and clips every allow to a field ceiling, in process and in the generated RLS helpers. `decideAdvisorInvitation`, `decideAdvisorJoin` and `advisorTenants` cover the invite, accept and overview steps.
