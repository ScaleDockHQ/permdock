---
"permdock": minor
---

`postgrestSources().customRoles`, `betterAuthCustomRoleSource` and `memoryPostgrestSources().customRoles` implement `rolesForMany`, so a subject with custom roles in several tenants costs one read instead of one per tenant. The Better Auth source reads `organizationRole` through `auth.$context.adapter` for that call and falls back to `listOrganizationRoles` per organisation.
