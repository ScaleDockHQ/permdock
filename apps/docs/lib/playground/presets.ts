import type { Definition, ResourceDefinition } from "./definition";

/**
 * Starting definitions: one where PermDock generates every policy, and one per
 * `permdock/rls` preset, where PermDock writes the helpers and the preset
 * writes the table policies.
 */

const organization: Definition["scopes"] = {
  organization: { key: "organization_id" },
};

const orgRoles: Definition["roles"] = {
  owner: { on: "organization" },
  member: { on: "organization" },
  viewer: { on: "organization" },
};

const orgPersonas: Definition["personas"] = {
  owner: {
    id: "00000000-0000-4000-8000-000000000001",
    tenant: "org-1",
    memberships: [{ scope: "organization", id: "org-1", roles: ["owner"] }],
  },
  member: {
    id: "00000000-0000-4000-8000-000000000002",
    tenant: "org-1",
    memberships: [{ scope: "organization", id: "org-1", roles: ["member"] }],
  },
  viewer: {
    id: "00000000-0000-4000-8000-000000000003",
    tenant: "org-1",
    memberships: [{ scope: "organization", id: "org-1", roles: ["viewer"] }],
  },
  outsider: {
    id: "00000000-0000-4000-8000-000000000004",
    tenant: "org-2",
    memberships: [{ scope: "organization", id: "org-2", roles: ["owner"] }],
  },
  anon: "anonymous",
};

const invoice: ResourceDefinition = {
  table: "public.invoices",
  fields: { id: "string", organization_id: "string", status: "string" },
  actions: ["read", "update", "delete"],
  collection: ["create"],
  tenant: { field: "organization_id", scope: "organization" },
};

const invoiceGrants: Definition["grants"] = [
  { allow: "invoice.read", to: ["owner", "member", "viewer"] },
  { allow: "invoice.create", to: ["owner", "member"] },
  { allow: "invoice.update", to: "owner" },
  { allow: "invoice.update", to: "member", where: { status: "draft" } },
  { allow: "invoice.delete", to: "owner" },
];

const invoiceRow = {
  invoice: { id: "inv-1", organization_id: "org-1", status: "draft" },
};

export type PlaygroundPreset = {
  readonly id: string;
  readonly label: string;
  readonly description: string;
  readonly definition: Definition;
};

export const DEFAULT_PRESET: PlaygroundPreset = {
  id: "generated",
  label: "Generated policies",
  description:
    "PermDock writes the helpers and every table policy from the grants, as permdock generate --only rls does.",
  definition: {
    scopes: organization,
    resources: { invoice },
    roles: orgRoles,
    grants: invoiceGrants,
    personas: orgPersonas,
    rows: invoiceRow,
  },
};

export const PRESETS: readonly PlaygroundPreset[] = [
  DEFAULT_PRESET,
  {
    id: "tenant-role",
    label: "tenantRole",
    description:
      "Each command needs its permission in the row's organization. The table policies are hand-written with permdock/rls.",
    definition: {
      scopes: organization,
      resources: { invoice },
      roles: orgRoles,
      grants: invoiceGrants,
      policies: [
        {
          preset: "tenantRole",
          table: "public.invoices",
          column: "organization_id",
          scope: "organization",
          permissions: {
            select: "invoice.read",
            insert: "invoice.create",
            update: "invoice.update",
            delete: "invoice.delete",
          },
        },
        {
          name: "invoices_update_draft",
          table: "public.invoices",
          command: "update",
          as: "restrictive",
          using: {
            or: [
              { eq: ["status", "draft"] },
              {
                permitted: [
                  "organization_id",
                  "invoice.delete",
                  "organization",
                ],
              },
            ],
          },
          check: {
            permitted: ["organization_id", "invoice.update", "organization"],
          },
        },
      ],
      personas: orgPersonas,
      rows: invoiceRow,
    },
  },
  {
    id: "tenant-member",
    label: "tenantMember",
    description:
      "Any member of the row's organization may read and write it, whatever the role.",
    definition: {
      scopes: organization,
      resources: {
        note: {
          table: "public.notes",
          fields: { id: "string", organization_id: "string", body: "string" },
          actions: ["read", "update"],
          collection: ["create"],
          tenant: { field: "organization_id", scope: "organization" },
        },
      },
      roles: orgRoles,
      grants: [
        { allow: "note.read", to: ["owner", "member", "viewer"] },
        { allow: "note.update", to: ["owner", "member"] },
        { allow: "note.create", to: ["owner", "member"] },
      ],
      policies: [
        {
          preset: "tenantMember",
          table: "public.notes",
          column: "organization_id",
          scope: "organization",
          commands: ["select", "insert", "update"],
        },
      ],
      personas: orgPersonas,
      rows: { note: { id: "note-1", organization_id: "org-1", body: "Hello" } },
    },
  },
  {
    id: "owner-only",
    label: "ownerOnly",
    description:
      "A row belongs to the user in its owner column; nobody else reaches it.",
    definition: {
      resources: {
        draft: {
          table: "public.drafts",
          fields: { id: "string", owner_id: "string", title: "string" },
          actions: ["read", "update", "delete"],
          collection: ["create"],
        },
      },
      grants: [
        {
          allow: "draft.read",
          to: "authenticated",
          where: { owner_id: { ref: "principal.id" } },
        },
        {
          allow: "draft.update",
          to: "authenticated",
          where: { owner_id: { ref: "principal.id" } },
        },
        {
          allow: "draft.delete",
          to: "authenticated",
          where: { owner_id: { ref: "principal.id" } },
        },
        {
          allow: "draft.create",
          to: "authenticated",
          check: { owner_id: { ref: "principal.id" } },
        },
      ],
      policies: [
        { preset: "ownerOnly", table: "public.drafts", column: "owner_id" },
      ],
      personas: {
        author: { id: "00000000-0000-4000-8000-000000000001" },
        someone: { id: "00000000-0000-4000-8000-000000000002" },
        anon: "anonymous",
      },
      rows: {
        draft: {
          id: "draft-1",
          owner_id: "00000000-0000-4000-8000-000000000001",
          title: "Plan",
        },
      },
    },
  },
  {
    id: "public-read-tenant-write",
    label: "publicReadTenantWrite",
    description:
      "Anyone reads every row, signed in or not; writes need the permission in the row's organization.",
    definition: {
      scopes: organization,
      resources: {
        article: {
          table: "public.articles",
          fields: { id: "string", organization_id: "string", title: "string" },
          actions: ["read", "update", "delete"],
          collection: ["create"],
          tenant: { field: "organization_id", scope: "organization" },
        },
      },
      roles: orgRoles,
      grants: [
        { allow: "article.read", to: "anyone" },
        { allow: "article.create", to: ["owner", "member"] },
        { allow: "article.update", to: ["owner", "member"] },
        { allow: "article.delete", to: "owner" },
      ],
      policies: [
        {
          preset: "publicReadTenantWrite",
          table: "public.articles",
          column: "organization_id",
          scope: "organization",
          permissions: {
            insert: "article.create",
            update: "article.update",
            delete: "article.delete",
          },
        },
      ],
      personas: orgPersonas,
      rows: {
        article: {
          id: "article-1",
          organization_id: "org-1",
          title: "Release notes",
        },
      },
    },
  },
  {
    id: "soft-delete-tenant",
    label: "softDeleteTenant",
    description:
      "Readers see rows that are not deleted; holders of the update permission also see deleted rows; nobody hard deletes.",
    definition: {
      scopes: organization,
      resources: {
        project: {
          table: "public.projects",
          fields: {
            id: "string",
            organization_id: "string",
            name: "string",
            deleted_at: "string?",
          },
          actions: ["read", "update"],
          collection: ["create"],
          tenant: { field: "organization_id", scope: "organization" },
        },
      },
      roles: orgRoles,
      grants: [
        {
          allow: "project.read",
          to: ["owner", "member", "viewer"],
          where: { deleted_at: { isNull: true } },
        },
        { allow: "project.read", to: "owner" },
        { allow: "project.update", to: "owner" },
        { allow: "project.create", to: ["owner", "member"] },
      ],
      policies: [
        {
          preset: "softDeleteTenant",
          table: "public.projects",
          column: "organization_id",
          scope: "organization",
          permissions: {
            select: "project.read",
            insert: "project.create",
            update: "project.update",
          },
        },
      ],
      personas: orgPersonas,
      rows: {
        project: {
          id: "project-1",
          organization_id: "org-1",
          name: "Website",
          deleted_at: "2026-11-30T09:00:00Z",
        },
      },
    },
  },
  {
    id: "storage-tenant-folder",
    label: "storageTenantFolder",
    description:
      "Files in a Storage bucket live under a folder named after the organization; each command needs its permission there.",
    definition: {
      scopes: organization,
      resources: {
        file: {
          fields: { id: "string", organization_id: "string", name: "string" },
          actions: ["read", "delete"],
          collection: ["create"],
          tenant: { field: "organization_id", scope: "organization" },
        },
      },
      roles: orgRoles,
      grants: [
        { allow: "file.read", to: ["owner", "member", "viewer"] },
        { allow: "file.create", to: ["owner", "member"] },
        { allow: "file.delete", to: "owner" },
      ],
      policies: [
        {
          preset: "storageTenantFolder",
          bucket: "documents",
          scope: "organization",
          permissions: {
            select: "file.read",
            insert: "file.create",
            delete: "file.delete",
          },
        },
      ],
      personas: orgPersonas,
      rows: {
        file: {
          id: "file-1",
          organization_id: "org-1",
          name: "org-1/contract.pdf",
        },
      },
    },
  },
];

export function presetText(preset: PlaygroundPreset): string {
  return `${JSON.stringify(preset.definition, null, 2)}\n`;
}

export function findPreset(id: string): PlaygroundPreset | undefined {
  return PRESETS.find((preset) => preset.id === id);
}
