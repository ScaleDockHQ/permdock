export default {
  permissions: "./policy.ts",
  policy: "./policy.ts",
  rls: {
    dialect: "supabase",
    authorize: "database",
    idTypes: { "*": "uuid", team: "bigint" },
    scopeTypes: { organization: "uuid", customer: "uuid" },
    tables: {
      chatThread: "chat_thread",
      arrayThread: "array_thread",
      arrayMessage: "array_message",
    },
    actions: {
      access: "none",
      manage: "none",
      audience: "none",
      audienceArray: "none",
      customerRead: "none",
      readConnection: "none",
    },
    rowHelpers: [
      "connection",
      "thread",
      "arrayThread",
      "message",
      "arrayMessage",
    ],
    contacts: { via: "contact" },
    memberships: {
      scopes: {
        organization: {
          table: "organization_members",
          columns: { organization: "organization_id" },
          user: "user_id",
          role: "role",
          via: "via",
        },
        customer: {
          table: "customer_contacts",
          columns: { organization: "organization_id", customer: "customer_id" },
          user: "user_id",
          role: "role",
          via: "via",
        },
      },
    },
  },
};
