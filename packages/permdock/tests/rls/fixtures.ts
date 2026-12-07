import { definePermissions, resource } from "../../src/index.ts";

/** The shape `supabase gen types typescript` writes for two tables. */
export type Database = {
  public: {
    Tables: {
      invoices: {
        Row: {
          id: string;
          organization_id: string;
          status: "draft" | "sent" | "paid";
          amount: number;
          locked: boolean;
          deleted_at: string | null;
        };
        Insert: Record<string, unknown>;
        Update: Record<string, unknown>;
        Relationships: [];
      };
      notes: {
        Row: { id: string; user_id: string; body: string };
        Insert: Record<string, unknown>;
        Update: Record<string, unknown>;
        Relationships: [];
      };
    };
    Views: Record<string, never>;
    Functions: Record<string, never>;
    Enums: { invoice_status: "draft" | "sent" | "paid" };
    CompositeTypes: Record<string, never>;
  };
};

export const permissions = definePermissions({
  invoice: resource({
    id: "id",
    actions: ["read", "create", "update", "delete"],
  }),
  document: resource({
    id: "id",
    actions: ["read", "create", "update", "delete"],
  }),
});
