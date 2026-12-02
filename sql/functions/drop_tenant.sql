drop function if exists acm_tools.drop_cust_account;
create or replace function acm_tools.drop_tenant(p_tenant_name text,
p_force boolean default false)
returns text
language plpgsql
as $body$
declare
v_sql text;
v_sql_schemas text:=' ';
v_sql_role text;
v_cnt int;
v_rec record;
begin
  v_sql_role :=p_tenant_name||'_owner';
  select count(*) into v_cnt from pg_roles where rolname=v_sql_role;
  if v_cnt=0 then
    raise exception 'Tenant % does not exist', p_tenant_name;
  else
    select count(*) into v_cnt from acm_tools.list_tenant_schemas(p_tenant_name);
  end if;
  if v_cnt>0 and not p_force then
   raise exception 'Tenant % still owns schemas. Use option p_force=true to cascade drop', p_tenant_name;
  else
   if v_cnt>0 then
       for v_rec in (select * from acm_tools.list_tenant_schemas(p_tenant_name)) loop
           v_sql_schemas:= v_sql_schemas||' drop schema '||v_rec.list_tenant_schemas|| ' cascade;';
       end loop;
       execute v_sql_schemas;
    end if;
	select acm_tools.drop_tenant_sd (p_tenant_name) into v_sql;
end if;
return v_sql_schemas||v_sql;
end;
$body$;

revoke execute on function acm_tools.drop_tenant from public;


