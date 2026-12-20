import project from "../project/permdock.config.ts";

export default {
  permissions: "../project/permissions.ts",
  policy: "../project/policy.ts",
  rls: { ...project.rls, authorize: "database", customRoles: true },
  supabase: { hook: { security: "definer" } },
};
