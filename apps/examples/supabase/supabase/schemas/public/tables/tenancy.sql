-- Organizations, who belongs to them with which role, and one tenant table.
-- `permdock generate` writes the policies on `projects` and the helpers they call.
create table public.organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null
);
alter table public.organizations enable row level security;

create table public.organization_members (
  organization_id uuid not null references public.organizations (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null check (role in ('owner', 'member', 'viewer')),
  primary key (organization_id, user_id)
);
create index organization_members_user_id_idx on public.organization_members (user_id);
alter table public.organization_members enable row level security;
-- Roles change on the server only; the hook and the helpers read this table.
revoke insert, update, delete on table public.organization_members from anon, authenticated;

create table public.projects (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations (id) on delete cascade,
  name text not null
);
create index projects_organization_id_idx on public.projects (organization_id);
alter table public.projects enable row level security;
