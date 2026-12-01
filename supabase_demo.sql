-- ============================================================
-- NSBIO Tech - Acces demonstration investisseurs (a executer UNE fois)
-- A lancer APRES supabase_setup.sql
-- ============================================================
create table if not exists public.demo_links (
  token      text primary key,
  label      text,
  expires_at timestamptz not null,
  active     boolean not null default true,
  uses       int not null default 0,
  last_seen  timestamptz,
  created_at timestamptz not null default now()
);
alter table public.demo_links enable row level security;
drop policy if exists "demo_gestion" on public.demo_links;
create policy "demo_gestion" on public.demo_links for all to authenticated
  using (public.is_mgr()) with check (public.is_mgr());

create or replace function public.demo_check(t text, first boolean default false) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r public.demo_links;
begin
  select * into r from public.demo_links where token = t;
  if not found then return jsonb_build_object('ok', false, 'why', 'inconnu'); end if;
  if not r.active then return jsonb_build_object('ok', false, 'why', 'bloque'); end if;
  if r.expires_at <= now() then return jsonb_build_object('ok', false, 'why', 'expire'); end if;
  update public.demo_links set last_seen = now(), uses = uses + case when first then 1 else 0 end where token = t;
  return jsonb_build_object('ok', true, 'exp', r.expires_at, 'label', r.label);
end $$;
revoke all on function public.demo_check(text, boolean) from public;
grant execute on function public.demo_check(text, boolean) to anon, authenticated;
-- Tout bloquer d'un coup :  update public.demo_links set active = false;
