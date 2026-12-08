-- permdock:seeds v1 schema=permdock
insert into "permdock".role_permissions (role, permission, grant_key, scope, effect) values
  ('owner', 'project.read', 'project.read', 'organization', 'allow'),
  ('owner', 'project.update', 'project.update', 'organization', 'allow'),
  ('owner', 'project.delete', 'project.delete', 'organization', 'allow'),
  ('owner', 'project.create', 'project.create', 'organization', 'allow'),
  ('owner', 'project.list', 'project.list', 'organization', 'allow'),
  ('member', 'project.read', 'project.read', 'organization', 'allow'),
  ('member', 'project.list', 'project.list', 'organization', 'allow'),
  ('member', 'project.create', 'project.create', 'organization', 'allow'),
  ('member', 'project.update', 'project.update', 'organization', 'allow'),
  ('viewer', 'project.read', 'project.read', 'organization', 'allow'),
  ('viewer', 'project.list', 'project.list', 'organization', 'allow')
on conflict (role, grant_key, scope) do update
  set permission = excluded.permission, effect = excluded.effect;
delete from "permdock".role_permissions
where (role, grant_key, scope) not in (values
  ('owner', 'project.read', 'organization'),
  ('owner', 'project.update', 'organization'),
  ('owner', 'project.delete', 'organization'),
  ('owner', 'project.create', 'organization'),
  ('owner', 'project.list', 'organization'),
  ('member', 'project.read', 'organization'),
  ('member', 'project.list', 'organization'),
  ('member', 'project.create', 'organization'),
  ('member', 'project.update', 'organization'),
  ('viewer', 'project.read', 'organization'),
  ('viewer', 'project.list', 'organization')
);
