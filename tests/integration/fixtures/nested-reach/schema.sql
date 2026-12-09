create table org_members (organization_id text not null, user_id text not null, role text not null);
create table entity_members (legal_entity_id text not null, organization_id text not null, user_id text not null, role text not null);
create table branch_members (branch_id text not null, organization_id text not null, user_id text not null, role text not null);
create table invoices (id text primary key, organization_id text not null, legal_entity_id text not null);
create table sites (id text primary key, organization_id text not null, branch_id text not null);
create table customers (id text primary key, organization_id text not null, site_id text not null);
create table bills (id text primary key, customer_id text not null);
create index on sites (branch_id);
create index on customers (site_id);
create index on bills (customer_id);
create index on invoices (legal_entity_id);

insert into org_members values ('T', 'u-admin', 'admin');
insert into entity_members values ('e1', 'T', 'u-acct', 'accountant');
insert into branch_members values ('b1', 'T', 'u-mgr', 'manager');
insert into invoices values ('i1', 'T', 'e1'), ('i2', 'T', 'e2'), ('i3', 'T', 'e1');
insert into sites values ('s1', 'T', 'b1'), ('s2', 'T', 'b2');
insert into customers values ('c1', 'T', 's1'), ('c2', 'T', 's2'), ('c3', 'T', 's1');
insert into bills values ('bill-1', 'c1'), ('bill-2', 'c2'), ('bill-3', 'c3');

-- The caller reads none of the parents: the helpers are the only way in.
grant usage on schema public to authenticated;
grant select on invoices, bills to authenticated;
