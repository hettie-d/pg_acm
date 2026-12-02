set client_min_messages to warning;

create role test_db_owner;
create role tenant2_sub_role;
create database test_db;
alter database test_db owner to test_db_owner;
create user test_db_admin password 'admin1';
grant test_db_owner to test_db_admin;
\connect test_db

set client_min_messages to warning;

\i pg_acm/_load_all.sql

create extension pgtap;

select * from acm_tools.enable_security();

begin;
	
alter event trigger fix_owner_grants disable;

select plan(86);

alter event trigger fix_owner_grants enable;


set role test_db_admin;
---create tenant---

select lives_ok($$
select * from acm_tools.create_tenant ('tenant1');
$$,'create tenant tenant1');

select has_role ('tenant1_owner', 'role tenant1_owner was created');

select function_privs_are ('acm_tools', 'create_schema_sd', array['text', 'text'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.create_schema_roles_sd');
select function_privs_are ('acm_tools','check_schema_perm' , array['text'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.create_schema_roles');
select function_privs_are ('acm_tools','check_stack' , array['text'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.check_stack');
select function_privs_are ('acm_tools','drop_schema_roles_sd' , array['text'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.drop_schema_roles_sd');
select function_privs_are ('acm_tools','assign_schema_role' , array['text','text','text','text','boolean', 'integer'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.assign_schema_role');
select function_privs_are ('acm_tools','assign_schema_role_sd' , array['text','text','text','text','boolean', 'integer'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.assign_schema_role_sd');
select function_privs_are ('acm_tools','revoke_role' , array['text','text','text'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.revoke_role');
select function_privs_are ('acm_tools','revoke_role_sd' , array['text','text','text'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.revoke_role_sd');
select function_privs_are ('acm_tools','assign_schema_app_role' , array['text','text','text','boolean'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.assign_schema_app_role');
select function_privs_are ('acm_tools','assign_schema_schema_owner_role' , array['text','text','text','boolean'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.assign_schema_schema_owner_role');
select function_privs_are ('acm_tools','assign_schema_ro_role' , array['text','text','text','boolean'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.assign_schema_ro_role');
select function_privs_are ('acm_tools','revoke_schema_app_role' , array['text','text'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.revoke_schema_app_role');
select function_privs_are ('acm_tools','revoke_schema_schema_owner_role' , array['text','text'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.revoke_schema_schema_owner_role');
select function_privs_are ('acm_tools','revoke_schema_ro_role' , array['text','text'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.revoke_schema_ro_role');
select function_privs_are ('acm_tools','create_role_for_schema' , array['text','boolean','boolean','boolean','boolean','boolean'], 'tenant1_owner', array['EXECUTE'], 'tenant1_owner should execute acm_tools.create_role_for_schema');

select lives_ok($$
select * from acm_tools.assign_tenant_role('tenant1', 'tenant_user1', 'tenant1');
$$, 'create tenant_user1 for tenant1');

select is(count(*)::int,1,$$alter trigger exists$$)
from  pg_event_trigger
             where evtname='rename_roles_for_schema' and evtenabled='O';

select lives_ok($$
select * from acm_tools.assign_tenant_role('tenant1', 'tenant_user1', 'tenant2');
$$, 'change password for tenant_user1');

select is_member_of ('tenant1_owner','tenant_user1', 'user tenant_user1 has tenant1_owner role');

select lives_ok($$
select * from acm_tools.create_tenant ('tenant2');
$$,'create tenant tenant2');
select lives_ok($$
select * from acm_tools.assign_tenant_role('tenant2', 'tenant_user2', 'tenant2');
$$, 'create tenant_user2 for tenant2');

select lives_ok($$set role tenant1_owner;$$,'role set to tenant1_owner');

select lives_ok($$create schema tenant1_schema1;$$,
'create schema tenant1_schema1 for tenant1 with all matching roles using nologin role');

select schema_owner_is ('tenant1_schema1', 'tenant1_schema1_owner', 'owner of tenant1_schema1 is tenant1_schema1_owner');
select lives_ok($$create schema if not exists tenant1_schema1$$,
'create schema if not exists works');

select lives_ok($$create schema tenant1_schema_old_name;$$, $$create schema for renaming$$);

alter schema tenant1_schema_old_name rename to tenant1_schema_new_name;

select schema_owner_is ('tenant1_schema_new_name', 'tenant1_schema_new_name_owner', 'owner of tenant1_schema_new_name is tenant1_schema_new_name_owner');

select is(count(*)::int,0,$$no roles with old schema name$$)
from pg_roles where rolname = 'tenant1_schema_old_name_read_only';


select isnt(count(*)::int,0,$$roles with new schema name were created$$)
  from pg_roles where rolname ='tenant1_schema_new_name_read_only';

select lives_ok($$set role tenant_user1;$$,'role set to tenant_user1');

select lives_ok($$create schema tenant1_schema2;$$,
'create schema tenant1_schema2 for tenant1 with all matching roles using login role');

select lives_ok($$set role tenant_user2;$$,'role set to tenant_user2');

select lives_ok($$create schema tenant2_schema1;$$,
'create schema tenant2_schema1 for tenant2 with all matching roles');
select lives_ok($$create schema tenant2_schema2;$$,
'create schema tenant2_schema2 for tenant2 with all matching roles');

select lives_ok($$drop schema tenant2_schema2;$$, 'drop tenant2_schema2 schema with associated roles');

select lives_ok($$create schema tenant2_schema3;$$, 'create schema tenant2_schema3 schema without using sd-function');

select lives_ok($$select * from acm_tools.assign_schema_schema_owner_role('tenant2_schema3', 'owner23_user', 'pwd')$$,
'create schema owner user for schema tenant2_schema3');

set role test_db_owner;

select lives_ok($$select * from acm_tools.assign_schema_app_role('tenant2_schema3', 'app23_user', 'pwd')$$,
'create schema app user for schema tenant2_schema3 using db_owner');

set role tenant_user2;

select isnt (-1,(select rolconnlimit from pg_roles where rolname='app23_user') , 'user conneciton limit set' );

select lives_ok ($$select * from acm_tools.assign_schema_ro_role('tenant2_schema3', 'ro23_user', 'pwd');$$, 'create ro user ro23_user for schema tenant2_schema3');

select throws_ok($$drop schema tenant1_schema2;$$,'42501', 'must be owner of schema tenant1_schema2', 'you are not allowed to drop schema tenant1_schema2') ;

select throws_ok($$select * from acm_tools.assign_schema_app_role('tenant2_schema1', 'app21_user');$$, 'P0001','NULL password for new user: app21_user',
$e$null password for new user: app21_user$e$);

select lives_ok($$select * from acm_tools.assign_schema_app_role
('tenant2_schema1', 'app21_user', 'passwd2');$$, $$create app user app21_user for tenant2_schema1$$);

set role postgres;

create temporary table tenant_password as select rolpassword from pg_authid where rolname ='app21_user';

set role tenant_user2;

select lives_ok($$select * from acm_tools.assign_schema_app_role
('tenant2_schema1', 'app21_user', 'passwd3');$$, $$change password for user app21_user$$);

set role postgres;

select isnt( rolpassword, (select rolpassword from tenant_password), 'password changed')
  from pg_authid where rolname ='app21_user';

create temporary table tenant_search_path as select substr (settings,13) as search_path
  from (select usename, unnest(useconfig) as settings from pg_shadow) a
  where substr (settings, 1, 12) ='search_path=' and usename ='ro23_user';

select is( 'tenant2_schema3, public', (select search_path from tenant_search_path), 'search_path was set up correctly');

set role tenant_user2;
select lives_ok ($$select * from acm_tools.assign_schema_ro_role('tenant2_schema1', 'ro23_user', null, false );$$, 'assign tenant2_schema1 read role to ro23_user with no path change');

set role postgres;

select is(substr (settings,13), (select search_path from tenant_search_path), $$search_path didn't change$$)
  from (select usename, unnest(useconfig) as settings from pg_shadow) a
  where substr (settings, 1, 12) ='search_path=' and usename ='ro23_user';

select lives_ok($$set role tenant_user1$$,'role set to tenant_user1');

select lives_ok($$select * from acm_tools.assign_schema_schema_owner_role
('tenant1_schema1', 'tenant_owner_user11', 'passwd1');$$, $$create owner user tenant_owner_user11 for tenant1_schema1$$);

select throws_ok($$select * from acm_tools.revoke_schema_app_role
('tenant2_schema1', 'app21_user');$$, 'P0001','You are not allowed to manage roles in schema tenant2_schema1', $$you are not allowed to manage roles in schema tenant2_schema1$$);

select lives_ok($$set role tenant_user2;$$,'role set to tenant_user2');

select lives_ok($$select * from acm_tools.revoke_schema_app_role
('tenant2_schema1', 'app21_user');$$, $$revoke read_write role on schema tenant2_schema1 from app21_user$$);

select lives_ok($$select * from acm_tools.assign_schema_app_role
('tenant2_schema1', 'app21_user');$$, $$assign app user role  to user app21_user for tenant2_schema1$$);

select lives_ok($$set role owner23_user;$$,'role set to owner23_user');

select lives_ok($$create table tenant2_schema3.table231 (
a int primary key,
b int
);$$, 'user owner23_user can create tables in schema tenant2_schema3');

select lives_ok($$create temp table t_table231 (
a int,
b int
);$$, 'user owner23_user can create temporary tables');

select lives_ok($$set role app23_user;$$,'role set to app23_user');

select lives_ok($$insert into tenant2_schema3.table231 values (1,2);$$,
 'user app23_user can insert into tables in schema tenant2_schema3');

select lives_ok($$truncate table tenant2_schema3.table231;$$,
 'user app23_user can truncate tables in schema tenant2_schema3');

select lives_ok($$set role ro23_user;$$,'role set to ro23_user');

select lives_ok($$select * from tenant2_schema3.table231;
$$, 'user ro23_user can select from tables in schema tenant2_schema3');

set role tenant_user2;

select lives_ok($$drop schema tenant2_schema3 cascade;$$, 'drop schema tenant2_schema3 schema without using sd-function');

select hasnt_role ('tenant2_schema3_owner', 'role tenant2_schema3_owner was dropped');
select hasnt_role ('tenant2_schema3_read_write', 'role tenant2_schema3_read_write was dropped');
select hasnt_role ('tenant2_schema3_read_only', 'role tenant2_schema3_read_only was dropped');

set role test_db_owner;

create table tenant2_schema1.table121 (
a int primary key,
b int
);

create type  tenant2_schema1.type1_record as (
aa text,
i int
);

set role postgres;

select lives_ok($$call acm_tools.reset_schema_owner ('tenant2_schema1','tenant2_sub_role')$$, 'reset_schema_owner works');
select lives_ok($$select jsonb_pretty(to_jsonb(acm_tools.list_schemas_roles ()))$$, 'list_schema_roles in jsonb format works');
select lives_ok($$select * from acm_tools.list_tenant_schemas_roles_flat ()$$, 'list_schema_roles in flat format works');

set role  test_db_owner;
select * from acm_tools.create_tenant ('tenant4');
select lives_ok($$select * from acm_tools.drop_tenant('tenant4')$$, 'empty tenant dropped');
select throws_ok ($$select * from acm_tools.drop_tenant('tenant1')$$, 'P0001',
'Tenant tenant1 still owns schemas. Use option p_force=true to cascade drop', $$can't drop non-empty tenant without force$$);
select lives_ok ($$select * from acm_tools.drop_tenant('tenant1', true)$$, 'drop non-empty tenant with force');

select is(count(*)::int,0,$$no more schemas for tenant1$$) from acm_tools.list_tenant_schemas('tenant1');

select throws_ok($$create extension postgres_fdw;$$,'P0001', 'Only superuser can create extension; error: must be owner of event trigger create_roles_for_schema', 'you are not allowed to create extensions') ;

set role postgres; --only superuser can create extensions

select lives_ok($$create extension postgis_tiger_geocoder cascade;$$,
                'create extension succeeds;');

-- the extension's own schema was created (by the extension, not by
-- create_roles_for_schema), so its objects have somewhere to live.
select has_schema('tiger'::name, 'the extension created its own "tiger" schema');

-- the extension owns its own objects in the "tiger" schema; fix_after did
-- not grant them to schema roles that do not exist, and create_roles_for_schema
-- did not create roles for the extension's own schema.
select is(count(*)::int, 0, 'no bogus schema roles were created for the extension')
  from pg_roles where rolname in ('tiger_read_only', 'tiger_read_write');

select lives_ok($$alter extension postgis_tiger_geocoder update;$$,
                'alter extension succeeds');
set role tenant2_owner;

select lives_ok($$create schema test_trigger;$$,
                'creating schema after extention creation');

select has_role('test_trigger_read_only', 'event trigger enabled');
select lives_ok($$select * from acm_tools.create_role_for_schema (
  p_schema_name => 'test_trigger',
  p_select => true,
  p_insert=> true);$$, 'select_insert role created');
create table test_trigger.test_table (a int);
set role test_trigger_si;
select lives_ok($$insert into test_trigger.test_table values (1);$$, ' test_trigger_si can insert');
select lives_ok($$select * from test_trigger.test_table;$$, ' test_trigger_si can select');


set role postgres;

select lives_ok($$drop extension postgis_tiger_geocoder;$$,
                'drop extension succeeds');


select * from finish();
set role postgres;
rollback;

\connect postgres
drop user test_db_admin;
drop database test_db;
drop role test_db_owner;
drop role tenant2_sub_role;
