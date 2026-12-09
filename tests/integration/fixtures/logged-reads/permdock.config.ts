export default {
  permissions: "./permissions.ts",
  policy: "./policy.ts",
  collect: { srcPath: ["."] },
  rls: {
    dialect: "guc",
    scopeTypes: { org: "text" },
    readAudit: { review: "care_plan.audit", retain: "400 days" },
  },
};
