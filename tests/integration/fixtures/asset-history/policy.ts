import {
  allow,
  definePermissions,
  definePolicy,
  memoryRelationSource,
  relation,
  resource,
} from "permdock";
import { z } from "zod";

// A portal contact reads the work orders opened on an asset while their
// customer owned it, never those of an earlier or later owner.
const Customer = z.object({ id: z.string() });
const Asset = z.object({ id: z.string() });
const WorkOrder = z.object({
  id: z.string(),
  assetId: z.string(),
  createdAt: z.string().nullable(),
});

export const permissions = definePermissions({
  customer: resource(Customer, {
    actions: ["read"],
    relations: { contact: { edge: "customer_contacts" } },
  }),
  asset: resource(Asset, {
    actions: ["read"],
    relations: {
      owner: {
        edge: "asset_owners",
        subject: "subject_id",
        startsAt: "starts_at",
        expiresAt: "ends_at",
        groups: {
          column: "kind",
          resources: { customer: "contact" },
          direct: "user",
        },
      },
    },
  }),
  workOrder: resource(WorkOrder, {
    actions: ["read", "update"],
    links: { asset: { field: "assetId", resource: "asset" } },
  }),
});

export const policy = definePolicy(permissions, {
  grants: [
    allow(permissions.workOrder.read, {
      to: relation(permissions.asset, "owner", {
        through: ["asset"],
        at: "createdAt",
      }),
    }),
    allow(permissions.workOrder.update, {
      to: relation(permissions.asset, "owner", { through: ["asset"] }),
    }),
  ],
  subject: (user: { readonly id: string }) => ({ id: user.id }),
});

export const rows = {
  customer: [{ id: "farm" }, { id: "fleet" }],
  asset: [{ id: "tractor" }, { id: "mower" }],
  workOrder: [
    { id: "w-2023", assetId: "tractor", createdAt: "2023-06-01T00:00:00Z" },
    { id: "w-2024", assetId: "tractor", createdAt: "2024-06-01T00:00:00Z" },
    { id: "w-handover", assetId: "tractor", createdAt: "2025-01-01T00:00:00Z" },
    { id: "w-2025", assetId: "tractor", createdAt: "2025-06-01T00:00:00Z" },
    { id: "w-mower", assetId: "mower", createdAt: "2024-06-01T00:00:00Z" },
    { id: "w-undated", assetId: "tractor", createdAt: null },
  ],
};

type Row = Readonly<Record<string, string | null>>;

export const tables: Readonly<Record<string, readonly Row[]>> = {
  customer_contacts: [
    { customer_id: "farm", user_id: "fiona" },
    { customer_id: "fleet", user_id: "felix" },
  ],
  asset_owners: [
    {
      asset_id: "tractor",
      kind: "customer",
      subject_id: "farm",
      starts_at: "2024-01-01T00:00:00Z",
      ends_at: "2025-01-01T00:00:00Z",
    },
    {
      asset_id: "tractor",
      kind: "customer",
      subject_id: "fleet",
      starts_at: "2025-01-01T00:00:00Z",
      ends_at: null,
    },
    {
      asset_id: "mower",
      kind: "user",
      subject_id: "mia",
      starts_at: null,
      ends_at: null,
    },
  ],
};

export const relations = memoryRelationSource(permissions, { rows, tables });

export const users = ["fiona", "felix", "mia", "nobody"] as const;

function literal(value: string | null): string {
  return value === null ? "null" : `'${value.replaceAll("'", "''")}'`;
}

function insert(table: string, items: readonly Row[]): string {
  const columns = Object.keys(items[0] ?? {});
  const values = items
    .map(
      (row) =>
        `(${columns.map((name) => literal(row[name] ?? null)).join(", ")})`,
    )
    .join(",\n  ");
  return `insert into ${table} (${columns.map((name) => `"${name}"`).join(", ")}) values\n  ${values};`;
}

export const schemaSql = `
create table customer (id text primary key);
create table asset (id text primary key);
create table "workOrder" (
  id text primary key,
  "assetId" text not null references asset (id),
  "createdAt" timestamptz
);
create table customer_contacts (customer_id text not null, user_id text not null);
create table asset_owners (
  asset_id text not null,
  kind text,
  subject_id text not null,
  starts_at timestamptz,
  ends_at timestamptz
);
`;

export const seedSql = [
  insert("customer", rows.customer),
  insert("asset", rows.asset),
  insert(`"workOrder"`, rows.workOrder),
  insert("customer_contacts", tables["customer_contacts"] ?? []),
  insert("asset_owners", tables["asset_owners"] ?? []),
].join("\n");
