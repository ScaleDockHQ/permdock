export default {
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "guc",
    scopeTypes: { tenant: "text" },
    authorize: "database",
    fixtures: "rls.fixtures.json",
    tables: {
      invoice: "invoices",
      // Bills carry a customer only: customer -> site -> branch.
      bill: {
        table: "bills",
        via: [
          {
            table: "customers",
            column: "site_id",
            key: "customer_id",
            type: "text",
          },
          {
            table: "sites",
            column: "branch_id",
            scope: "branch",
            type: "text",
          },
        ],
      },
    },
    memberships: {
      scopes: {
        organization: {
          table: "org_members",
          user: "user_id",
          role: "role",
          columns: { organization: "organization_id" },
        },
        legal_entity: {
          table: "entity_members",
          user: "user_id",
          role: "role",
          columns: {
            legal_entity: "legal_entity_id",
            organization: "organization_id",
          },
        },
        branch: {
          table: "branch_members",
          user: "user_id",
          role: "role",
          columns: { branch: "branch_id", organization: "organization_id" },
        },
      },
    },
  },
};
