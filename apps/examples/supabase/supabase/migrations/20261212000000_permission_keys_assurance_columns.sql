DROP VIEW "permdock"."permission_keys";

CREATE VIEW "permdock"."permission_keys" WITH (security_invoker=true) AS  SELECT permission,
    scope,
    effect,
    grant_key,
    conditioned,
    assured,
    acr,
    amr,
    max_age
   FROM ( VALUES ('project.create'::text,'organization'::text,'allow'::text,'project.create'::text,false,false,NULL::text[],NULL::text[],NULL::integer), ('project.delete'::text,'organization'::text,'allow'::text,'project.delete'::text,false,false,NULL::text[],NULL::text[],NULL::integer), ('project.list'::text,'organization'::text,'allow'::text,'project.list'::text,false,false,NULL::text[],NULL::text[],NULL::integer), ('project.read'::text,'organization'::text,'allow'::text,'project.read'::text,false,false,NULL::text[],NULL::text[],NULL::integer), ('project.update'::text,'organization'::text,'allow'::text,'project.update'::text,false,false,NULL::text[],NULL::text[],NULL::integer)) v(permission, scope, effect, grant_key, conditioned, assured, acr, amr, max_age);

GRANT SELECT ON TABLE "permdock"."permission_keys" TO "authenticated";

