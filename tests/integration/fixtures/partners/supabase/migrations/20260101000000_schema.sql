create table public.partners (
  id uuid primary key,
  name text not null,
  slug text not null unique,
  disabled_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.partner_members (
  partner_id uuid not null references public.partners (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null,
  disabled_at timestamptz,
  primary key (partner_id, user_id)
);

create table public.organizations (
  id uuid primary key,
  name text not null,
  slug text not null unique,
  partner_id uuid references public.partners (id),
  disabled_at timestamptz,
  secret_billing_note text not null default 'confidential',
  created_at timestamptz not null default now()
);

create table public.organization_users (
  organization_id uuid not null references public.organizations (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null,
  primary key (organization_id, user_id)
);

create table public.user_roles (
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null,
  primary key (user_id, role)
);

create table public.support_sessions (
  id uuid primary key,
  actor_id uuid not null references auth.users (id),
  target_id uuid not null references auth.users (id),
  tenant_id uuid references public.organizations (id),
  session_kind text not null default 'support',
  grant_ref text,
  ended_at timestamptz,
  expires_at timestamptz not null
);

create table public.invoices (
  id uuid primary key,
  organization_id uuid not null references public.organizations (id) on delete cascade,
  amount_cents integer not null default 1000
);

alter table public.partners enable row level security;
alter table public.partner_members enable row level security;
alter table public.organizations enable row level security;
alter table public.organization_users enable row level security;
alter table public.user_roles enable row level security;
alter table public.support_sessions enable row level security;
alter table public.invoices enable row level security;
