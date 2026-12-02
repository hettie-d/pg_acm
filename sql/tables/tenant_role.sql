do $$
begin
  if to_regclass('acm_tools.account_role') is not null then
    alter table acm_tools.account_role rename to tenant_role;
    alter table acm_tools.tenant_role rename column account_role_name to tenant_role_name;
  end if;
end;
$$;
create table if not exists acm_tools.tenant_role (
  tenant_role_name text primary key
);
