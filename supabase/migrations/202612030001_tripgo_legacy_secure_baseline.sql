-- TripGo baseline schema/RLS for the existing legacy JSON application.
-- BACK UP your project and inspect existing schema/policies before running.
create table if not exists public.tripgo_users(user_id uuid primary key references auth.users(id) on delete cascade,role text not null check(role in ('admin','manager','staff')),created_at timestamptz not null default now());
alter table public.tripgo_users drop constraint if exists tripgo_users_role_check;
alter table public.tripgo_users add constraint tripgo_users_role_check check(role in ('admin','manager','staff'));
create table if not exists public.tripgo_data(id integer primary key check(id=1),payload jsonb not null default '{}'::jsonb,updated_by uuid references auth.users(id),updated_at timestamptz not null default now());
create table if not exists public.tripgo_settings(id integer primary key check(id=1),payload jsonb not null default '{}'::jsonb,updated_by uuid references auth.users(id),updated_at timestamptz not null default now());
create table if not exists public.tripgo_public(id integer primary key check(id=1),payload jsonb not null default '{}'::jsonb,updated_at timestamptz not null default now());
create or replace function public.tripgo_is_admin_or_manager() returns boolean language sql stable security definer set search_path=public as $$ select exists(select 1 from public.tripgo_users where user_id=auth.uid() and role in ('admin','manager')); $$;
create or replace function public.tripgo_is_admin() returns boolean language sql stable security definer set search_path=public as $$ select exists(select 1 from public.tripgo_users where user_id=auth.uid() and role='admin'); $$;
revoke all on function public.tripgo_is_admin_or_manager() from public; revoke all on function public.tripgo_is_admin() from public;
grant execute on function public.tripgo_is_admin_or_manager() to authenticated; grant execute on function public.tripgo_is_admin() to authenticated;
alter table public.tripgo_users enable row level security; alter table public.tripgo_data enable row level security; alter table public.tripgo_settings enable row level security; alter table public.tripgo_public enable row level security;
-- Clear old rules so permissive policies cannot OR with this baseline.
do $$ declare p record; begin for p in select tablename,policyname from pg_policies where schemaname='public' and tablename in ('tripgo_users','tripgo_data','tripgo_settings','tripgo_public') loop execute format('drop policy %I on public.%I',p.policyname,p.tablename); end loop; end $$;
revoke all on public.tripgo_users from anon,public; revoke all on public.tripgo_data from anon,public; revoke all on public.tripgo_settings from anon,public; revoke all on public.tripgo_public from anon,public;
grant select,insert,update,delete on public.tripgo_users to authenticated; grant select,insert,update on public.tripgo_data,public.tripgo_settings to authenticated; grant select on public.tripgo_public to anon,authenticated; grant insert,update on public.tripgo_public to authenticated;
create policy "tripgo profile self read" on public.tripgo_users for select to authenticated using(user_id=auth.uid());
create policy "tripgo admin manager read profiles" on public.tripgo_users for select to authenticated using(public.tripgo_is_admin_or_manager());
create policy "tripgo admin insert profiles" on public.tripgo_users for insert to authenticated with check(public.tripgo_is_admin());
create policy "tripgo admin update profiles" on public.tripgo_users for update to authenticated using(public.tripgo_is_admin()) with check(public.tripgo_is_admin());
create policy "tripgo admin delete profiles" on public.tripgo_users for delete to authenticated using(public.tripgo_is_admin());
create policy "tripgo data manager read" on public.tripgo_data for select to authenticated using(public.tripgo_is_admin_or_manager());
create policy "tripgo data manager insert" on public.tripgo_data for insert to authenticated with check(public.tripgo_is_admin_or_manager());
create policy "tripgo data manager update" on public.tripgo_data for update to authenticated using(public.tripgo_is_admin_or_manager()) with check(public.tripgo_is_admin_or_manager());
create policy "tripgo settings manager read" on public.tripgo_settings for select to authenticated using(public.tripgo_is_admin_or_manager());
create policy "tripgo settings manager insert" on public.tripgo_settings for insert to authenticated with check(public.tripgo_is_admin_or_manager());
create policy "tripgo settings manager update" on public.tripgo_settings for update to authenticated using(public.tripgo_is_admin_or_manager()) with check(public.tripgo_is_admin_or_manager());
create policy "tripgo public read" on public.tripgo_public for select to anon,authenticated using(true);
create policy "tripgo public manager insert" on public.tripgo_public for insert to authenticated with check(public.tripgo_is_admin_or_manager());
create policy "tripgo public manager update" on public.tripgo_public for update to authenticated using(public.tripgo_is_admin_or_manager()) with check(public.tripgo_is_admin_or_manager());
-- After creating your own Auth user, insert its UUID as the first Admin:
-- insert into public.tripgo_users(user_id,role) values('YOUR-AUTH-USER-UUID','admin');
