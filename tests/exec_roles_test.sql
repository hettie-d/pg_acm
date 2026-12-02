-- pgTAP tests for the per-schema exec roles (<schema>_exec_create,
-- <schema>_exec_api, <schema>_exec_report) and for fix_owner_grants making
-- functions/procedures SECURITY DEFINER and executable only by <schema>_exec_api.
--
-- Run from the directory that contains the pg_acm checkout, as a superuser:
--   psql -d postgres -f pg_acm/tests/exec_roles_test.sql

set client_min_messages to warning;

create role exec_test_db_owner;
create database exec_test_db;
alter database exec_test_db owner to exec_test_db_owner;
create user exec_test_db_admin password 'admin1';
grant exec_test_db_owner to exec_test_db_admin;
\connect exec_test_db

set client_min_messages to warning;

\i pg_acm/_load_all.sql

create extension pgtap;

select * from acm_tools.enable_security();

begin;

-- plan() creates temp tables; keep fix_owner_grants away from pg_temp.
alter event trigger fix_owner_grants disable;
select plan(48);
alter event trigger fix_owner_grants enable;

set role exec_test_db_admin;
select * from acm_tools.create_tenant('ext1');
set role ext1_owner;

---- schema creation creates the three new roles ----

select lives_ok($$create schema ex1;$$, 'create schema ex1');

select has_role('ex1_exec_create', 'role ex1_exec_create was created');
select has_role('ex1_exec_api',    'role ex1_exec_api was created');
select has_role('ex1_exec_report', 'role ex1_exec_report was created');

select schema_privs_are('ex1', 'ex1_exec_create', array['USAGE'], 'ex1_exec_create has usage on schema ex1');
select schema_privs_are('ex1', 'ex1_exec_api',    array['USAGE'], 'ex1_exec_api has usage on schema ex1');
select schema_privs_are('ex1', 'ex1_exec_report', array['USAGE'], 'ex1_exec_report has usage on schema ex1');

---- fix_owner_grants on functions and procedures ----

create table ex1.items (id int primary key);

select lives_ok($$
  create function ex1.add_item(p_id int) returns void language sql
  as 'insert into ex1.items values (p_id)';
$$, 'create function ex1.add_item');

select lives_ok($$
  create function ex1.item_count() returns int language sql
  as 'select count(*)::int from ex1.items';
$$, 'create function ex1.item_count');

select lives_ok($$
  create procedure ex1.add_item_proc(p_id int) language sql
  as 'insert into ex1.items values (p_id)';
$$, 'create procedure ex1.add_item_proc');

select is_definer('ex1', 'add_item',      array['integer'], 'ex1.add_item is security definer');
select is_definer('ex1', 'item_count',    array[]::name[],  'ex1.item_count is security definer');
select is_definer('ex1', 'add_item_proc', array['integer'], 'ex1.add_item_proc is security definer');

select function_owner_is('ex1', 'add_item', array['integer'], 'ex1_owner', 'ex1.add_item is owned by ex1_owner');

select function_privs_are('ex1', 'add_item',      array['integer'], 'ex1_exec_api', array['EXECUTE'], 'ex1_exec_api can execute ex1.add_item');
select function_privs_are('ex1', 'item_count',    array[]::name[],  'ex1_exec_api', array['EXECUTE'], 'ex1_exec_api can execute ex1.item_count');
select function_privs_are('ex1', 'add_item_proc', array['integer'], 'ex1_exec_api', array['EXECUTE'], 'ex1_exec_api can execute ex1.add_item_proc');

-- execute was revoked from PUBLIC, so other schema roles cannot run it
select function_privs_are('ex1', 'item_count', array[]::name[], 'ex1_read_only',  array[]::text[], 'ex1_read_only cannot execute ex1.item_count');
select function_privs_are('ex1', 'item_count', array[]::name[], 'ex1_read_write', array[]::text[], 'ex1_read_write cannot execute ex1.item_count');

-- exec_api gets no object privileges
select table_privs_are('ex1', 'items', 'ex1_exec_api', array[]::text[], 'ex1_exec_api has no privileges on ex1.items');

---- a login user with only ex1_exec_api ----

set role postgres;
create user ex1_api_user password 'api1';
grant ex1_exec_api to ex1_api_user;
set role ext1_owner;
select lives_ok($$select * from acm_tools.assign_schema_ro_role('ex1', 'ex1_ro_user', 'ro1');$$,
  'create read-only user ex1_ro_user');

set role ex1_api_user;

select lives_ok($$select ex1.add_item(1)$$,    'ex1_api_user can call function ex1.add_item');
select lives_ok($$call ex1.add_item_proc(2)$$, 'ex1_api_user can call procedure ex1.add_item_proc');
select is(ex1.item_count(), 2,                 'ex1_api_user can call ex1.item_count and sees both rows');

select throws_ok($$select * from ex1.items$$,          '42501', null, 'ex1_api_user cannot select from ex1.items directly');
select throws_ok($$insert into ex1.items values (3)$$, '42501', null, 'ex1_api_user cannot insert into ex1.items directly');

set role ex1_ro_user;

select lives_ok($$select * from ex1.items$$,     'ex1_ro_user can select from ex1.items');
select throws_ok($$select ex1.item_count()$$, '42501', null, 'ex1_ro_user cannot execute ex1.item_count');

---- schemas without an exec_api role are left alone ----

set role exec_test_db_owner;

select lives_ok($$
  create function public.pub_fn() returns int language sql as 'select 1';
$$, 'create function in public (no public_exec_api role) succeeds');

select isnt_definer('public', 'pub_fn', array[]::name[], 'public.pub_fn is not made security definer');
select function_privs_are('public', 'pub_fn', array[]::name[], 'ex1_read_only', array['EXECUTE'], 'public.pub_fn is still executable by everyone');

---- renaming a schema renames the exec roles ----

set role ext1_owner;

alter schema ex1 rename to ex1_new;

select has_role('ex1_new_exec_create', 'ex1_exec_create was renamed to ex1_new_exec_create');
select has_role('ex1_new_exec_api',    'ex1_exec_api was renamed to ex1_new_exec_api');
select has_role('ex1_new_exec_report', 'ex1_exec_report was renamed to ex1_new_exec_report');
select hasnt_role('ex1_exec_api',      'no role ex1_exec_api is left after rename');

select lives_ok($$
  create function ex1_new.after_rename() returns int language sql as 'select 1';
$$, 'create function in renamed schema ex1_new');
select function_privs_are('ex1_new', 'after_rename', array[]::name[], 'ex1_new_exec_api', array['EXECUTE'], 'ex1_new_exec_api can execute ex1_new.after_rename');

---- dropping a schema drops the exec roles ----

select lives_ok($$drop schema ex1_new cascade;$$, 'drop schema ex1_new');

select hasnt_role('ex1_new_exec_create', 'ex1_new_exec_create was dropped');
select hasnt_role('ex1_new_exec_api',    'ex1_new_exec_api was dropped');
select hasnt_role('ex1_new_exec_report', 'ex1_new_exec_report was dropped');

select lives_ok($$create schema ex2;$$, 'create schema ex2');
select lives_ok($$drop schema ex2;$$,   'drop schema ex2');
select hasnt_role('ex2_exec_create', 'ex2_exec_create was dropped with schema ex2');
select hasnt_role('ex2_exec_api',    'ex2_exec_api was dropped with schema ex2');
select hasnt_role('ex2_exec_report', 'ex2_exec_report was dropped with schema ex2');
select lives_ok($$create schema ex2;$$, 'schema ex2 can be created again after drop');

---- schema name length leaves room for the longest role suffix ----

select throws_ok($$create schema ex_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;$$, 'P0001', null,
  'schema name of 52 characters is rejected');

select * from finish();
set role postgres;
rollback;

\connect postgres
drop user exec_test_db_admin;
drop database exec_test_db;
drop role exec_test_db_owner;
