import { CALLER_TENANTS, SCALE_TABLES } from "./scale-seed.ts";
import { KIND, ROW_TIERS, TENANTS, uuidOf, uuidSql } from "./tiers.ts";

const ROWS = {
  smoke: 2_000,
  "100k": ROW_TIERS["100k"],
  "1M": ROW_TIERS["1M"],
  "10M": 10_000_000,
} as const;

export type Dataset = {
  tier: keyof typeof ROWS;
  layout: "hot" | "spread";
  rows: number;
  tenants: number;
  objects: number;
  rolesPerTenant: number;
};

export function datasets(tier?: string): Dataset[] {
  const tiers = (["smoke", "100k", "1M", "10M"] as const).filter((name) =>
    tier === undefined ? name !== "smoke" : name === tier,
  );
  if (tiers.length === 0) {
    throw new Error(`Unknown item tier: ${String(tier)}`);
  }
  return tiers.flatMap((name) =>
    (["hot", "spread"] as const).map((layout) => ({
      tier: name,
      layout,
      rows: ROWS[name],
      tenants: layout === "hot" ? 1 : TENANTS,
      objects: Math.min(ROWS[name], 100_000),
      rolesPerTenant: name === "smoke" ? 2 : 50,
    })),
  );
}

export const outsider = uuidOf(KIND.user, TENANTS);
export const caller = (tenant: number): string => uuidOf(KIND.user, tenant);
export const org = (tenant: number): string => uuidOf(KIND.tenant, tenant);
export const item = (tenant: number, position: number, data: Dataset): string =>
  uuidOf(KIND.item, position * data.tenants + tenant);

export const ITEM_TABLES = `${SCALE_TABLES}
alter table public.item add column title text not null,
  add column revision integer not null default 0;
create unique index on public.organization_members (user_id, organization_id);
create unique index on storage.objects (bucket_id, name collate "C");
`;

/**
 * Each caller edits one tenant through a custom role and reads eleven as a
 * member.
 */
export function itemSeed(data: Dataset): string[] {
  const organisation = uuidSql(KIND.tenant, "t");
  const owner = uuidSql(KIND.user, "t");
  const setup = `
insert into auth.users (id)
  select ${owner} from generate_series(0, ${TENANTS}) t;
insert into public.organization_members (organization_id, user_id, role)
  select ${uuidSql(KIND.tenant, `(t + i) % ${TENANTS}`)}, ${owner},
         case when i = 0 then 'editor0' else 'member' end
  from generate_series(0, ${TENANTS - 1}) t, generate_series(0, ${CALLER_TENANTS - 1}) i;
alter table permdock.custom_role_permissions disable trigger user;
insert into permdock.custom_role_permissions (tenant_id, scope, role, permission, effect)
  select ${organisation}, 'tenant', 'editor' || r, p, 'allow'
  from generate_series(0, ${TENANTS - 1}) t,
       generate_series(0, ${data.rolesPerTenant - 1}) r,
       unnest(array['item.read', 'item.update']) p;
alter table permdock.custom_role_permissions enable trigger user;
select permdock.permdock_recompile_custom_roles();
insert into storage.objects (bucket_id, name, owner)
  select 'files', ${organisation} || '/' || n || '.bin', ${owner}
  from (select n, n % ${data.tenants} t from generate_series(0, ${data.objects - 1}) n) s;`;
  const batches = [setup];
  const batch = 250_000;
  for (let start = 0; start < data.rows; start += batch) {
    batches.push(`
insert into public.item (id, "orgId", "ownerId", title)
  select ${uuidSql(KIND.item, "n")}, ${organisation}, ${owner}, 'Service request ' || n
  from (select n, n % ${data.tenants} t
        from generate_series(${start}, ${Math.min(start + batch, data.rows) - 1}) n) s;`);
  }
  return [...batches, 'create index on public.item ("orgId", id)', "analyze"];
}
