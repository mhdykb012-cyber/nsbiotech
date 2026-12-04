-- ============================================================
-- NSBIO Tech v9 - Configuration d'UNE structure (a executer UNE fois par projet Supabase)
-- Supabase > SQL Editor > New query > coller tout ce fichier > Run
-- Chaque structure a son PROPRE projet Supabase : aucune donnee partagee entre structures.
-- Le script est reexecutable sans risque (mise a jour d'une base existante).
-- ============================================================

-- 1) PROFILS : resp = Responsable, op = Operateur, aud = Auditeur, admin = Administrateur NSBIO Tech
create table if not exists public.profiles (
  id         uuid primary key references auth.users(id) on delete cascade,
  email      text,
  name       text,
  role       text not null default 'aud',
  active     boolean not null default true,
  created_at timestamptz default now()
);
alter table public.profiles add column if not exists active boolean not null default true;
alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check check (role in ('resp','op','aud','admin'));
alter table public.profiles enable row level security;

-- Role de la personne connectee (NULL si compte desactive : plus aucun acces aux donnees)
create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid() and active
$$;
create or replace function public.is_mgr() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.my_role() in ('resp','admin'), false)
$$;

drop policy if exists "profil_lecture" on public.profiles;
drop policy if exists "profil_gestion" on public.profiles;
create policy "profil_lecture" on public.profiles for select to authenticated
  using (id = auth.uid() or public.my_role() = 'admin' or (public.my_role() = 'resp' and role <> 'admin'));
create policy "profil_gestion" on public.profiles for update to authenticated
  using (public.my_role() = 'admin' or (public.my_role() = 'resp' and role <> 'admin' and id <> auth.uid()))
  with check (public.my_role() = 'admin' or (public.my_role() = 'resp' and role <> 'admin'));

-- 2) INVITATIONS : on ne cree un compte qu'avec une adresse e-mail invitee + un code d'activation
create table if not exists public.invites (
  email      text primary key,
  name       text,
  role       text not null default 'aud' check (role in ('resp','op','aud','admin')),
  code       text not null,
  created_by uuid default auth.uid(),
  created_at timestamptz default now()
);
alter table public.invites enable row level security;
drop policy if exists "invites_gestion" on public.invites;
create policy "invites_gestion" on public.invites for all to authenticated
  using (public.is_mgr())
  with check (public.my_role() = 'admin' or (public.my_role() = 'resp' and role <> 'admin'));

-- Verification publique avant creation du compte (repond seulement oui/non)
create or replace function public.invite_check(p_email text, p_code text) returns boolean
language sql security definer set search_path = public as $$
  select exists (select 1 from public.invites
                 where email = lower(trim(p_email)) and upper(code) = upper(trim(p_code)))
$$;
revoke all on function public.invite_check(text, text) from public;
grant execute on function public.invite_check(text, text) to anon, authenticated;

-- Creation du profil a l'inscription : refusee sans invitation + code valides
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare inv public.invites;
begin
  select * into inv from public.invites where email = lower(new.email);
  if not found or upper(inv.code) <> upper(coalesce(new.raw_user_meta_data->>'code','')) then
    raise exception 'Inscription refusee : adresse non invitee ou code incorrect.';
  end if;
  insert into public.profiles (id, email, name, role)
  values (new.id, new.email, coalesce(nullif(inv.name,''), split_part(new.email,'@',1)), inv.role);
  delete from public.invites where email = inv.email;
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- Activation des comptes SANS e-mail (compte cree deja confirme)
create extension if not exists pgcrypto with schema extensions;

create or replace function public.activate_account(p_email text, p_code text, p_password text) returns boolean
language plpgsql security definer set search_path = public, auth, extensions as $$
declare
  e   text := lower(trim(p_email));
  uid uuid := gen_random_uuid();
  inv public.invites;
begin
  if char_length(coalesce(p_password, '')) < 8 then
    raise exception 'Le mot de passe doit contenir au moins 8 caracteres.';
  end if;
  select * into inv from public.invites where email = e and upper(code) = upper(trim(p_code));
  if not found then
    raise exception 'Adresse non invitee ou code incorrect.';
  end if;
  if exists (select 1 from auth.users where lower(email) = e) then
    raise exception 'Un compte existe deja pour cette adresse : connectez-vous.';
  end if;
  -- l'insertion declenche handle_new_user : creation du profil et suppression de l'invitation
  insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
    raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
    confirmation_token, recovery_token, email_change_token_new, email_change)
  values ('00000000-0000-0000-0000-000000000000', uid, 'authenticated', 'authenticated', e,
    crypt(p_password, gen_salt('bf')), now(),
    '{"provider":"email","providers":["email"]}'::jsonb, jsonb_build_object('code', inv.code),
    now(), now(), '', '', '', '');
  insert into auth.identities (id, user_id, provider_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
  values (gen_random_uuid(), uid, uid::text,
    jsonb_build_object('sub', uid::text, 'email', e, 'email_verified', true), 'email', now(), now(), now());
  return true;
end $$;
revoke all on function public.activate_account(text, text, text) from public;
grant execute on function public.activate_account(text, text, text) to anon, authenticated;

-- 3) ABONNEMENT (pilote uniquement par l'administrateur NSBIO Tech)
--    pending = decompte non lance | active = decompte en cours | suspended = decompte fige
create table if not exists public.subscription (
  id           int primary key default 1 check (id = 1),
  status       text not null default 'pending' check (status in ('pending','active','suspended')),
  plan         text,
  start_at     timestamptz,
  end_at       timestamptz,
  suspended_at timestamptz,
  left_iv      interval,
  span_iv      interval,
  updated_at   timestamptz default now()
);
insert into public.subscription (id) values (1) on conflict do nothing;
alter table public.subscription enable row level security;
drop policy if exists "sub_lecture" on public.subscription;
create policy "sub_lecture" on public.subscription for select to authenticated using (public.my_role() is not null);
-- aucune regle d'ecriture : seules les fonctions ci-dessous (reservees a l'admin) modifient la table

create table if not exists public.sub_log (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  by uuid default auth.uid(),
  action text, detail text
);
alter table public.sub_log enable row level security;
drop policy if exists "sub_log_lecture" on public.sub_log;
create policy "sub_log_lecture" on public.sub_log for select to authenticated using (public.my_role() = 'admin');

create or replace function public.sub_ok() returns boolean
language sql security definer set search_path = public as $$
  select coalesce((select status = 'active' and end_at > now() from public.subscription where id = 1), false)
$$;

create or replace function public.sub_status() returns jsonb
language plpgsql security definer set search_path = public as $$
declare r public.subscription; l numeric; sp numeric;
begin
  select * into r from public.subscription where id = 1;
  if not found then return jsonb_build_object('status','pending','now',now()); end if;
  if r.status = 'suspended' then
    l := extract(epoch from r.left_iv) * 1000; sp := extract(epoch from r.span_iv) * 1000;
  elsif r.status = 'active' then
    l := extract(epoch from (r.end_at - now())) * 1000; sp := extract(epoch from (r.end_at - r.start_at)) * 1000;
  end if;
  return jsonb_build_object('status', r.status, 'plan', r.plan, 'start', r.start_at, 'end', r.end_at,
    'left_ms', l, 'span_ms', sp, 'now', now(), 'ok', (r.status = 'active' and r.end_at > now()));
end $$;
revoke all on function public.sub_status() from public;
grant execute on function public.sub_status() to authenticated;

create or replace function public._sub_admin() returns void
language plpgsql security definer set search_path = public as $$
begin
  if public.my_role() is distinct from 'admin' then raise exception 'Reserve a l''administrateur NSBIO Tech.'; end if;
end $$;
revoke all on function public._sub_admin() from public;

-- Lancer le decompte (nouvel abonnement) : demarre maintenant pour k mois
create or replace function public.sub_start(k int, p text default null) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform public._sub_admin();
  if k < 1 or k > 60 then raise exception 'Duree invalide (1 a 60 mois).'; end if;
  insert into public.subscription (id,status,plan,start_at,end_at)
    values (1,'active',coalesce(p,k||' mois'),now(),now()+make_interval(months=>k))
  on conflict (id) do update set status='active', plan=excluded.plan, start_at=excluded.start_at,
    end_at=excluded.end_at, suspended_at=null, left_iv=null, span_iv=null, updated_at=now();
  insert into public.sub_log(action,detail) values ('start', k||' mois');
  return public.sub_status();
end $$;

-- Renouveler : ajoute k mois (a la fin en cours, ou a partir de maintenant si expire)
create or replace function public.sub_renew(k int) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r public.subscription;
begin
  perform public._sub_admin();
  if k < 1 or k > 60 then raise exception 'Duree invalide (1 a 60 mois).'; end if;
  select * into r from public.subscription where id = 1 for update;
  if not found or r.status = 'pending' then return public.sub_start(k); end if;
  if r.status = 'suspended' then
    update public.subscription set left_iv = left_iv + make_interval(months=>k),
      span_iv = left_iv + make_interval(months=>k), plan = k||' mois', updated_at = now() where id = 1;
  else
    update public.subscription set start_at = now(), end_at = greatest(end_at, now()) + make_interval(months=>k),
      plan = k||' mois', updated_at = now() where id = 1;
  end if;
  insert into public.sub_log(action,detail) values ('renew', k||' mois');
  return public.sub_status();
end $$;

-- Suspendre : lecture seule immediate, le decompte est fige
create or replace function public.sub_suspend() returns jsonb
language plpgsql security definer set search_path = public as $$
declare r public.subscription;
begin
  perform public._sub_admin();
  select * into r from public.subscription where id = 1 for update;
  if not found or r.status <> 'active' then raise exception 'Seul un abonnement en cours peut etre suspendu.'; end if;
  update public.subscription set status='suspended', suspended_at=now(),
    left_iv = greatest(end_at - now(), interval '0'), span_iv = end_at - start_at, updated_at=now() where id = 1;
  insert into public.sub_log(action,detail) values ('suspend', null);
  return public.sub_status();
end $$;

-- Reprendre : le decompte repart la ou il s'etait arrete
create or replace function public.sub_resume() returns jsonb
language plpgsql security definer set search_path = public as $$
declare r public.subscription;
begin
  perform public._sub_admin();
  select * into r from public.subscription where id = 1 for update;
  if not found or r.status <> 'suspended' then raise exception 'L''abonnement n''est pas suspendu.'; end if;
  update public.subscription set status='active', end_at = now() + left_iv,
    start_at = now() - (span_iv - left_iv), suspended_at=null, left_iv=null, span_iv=null, updated_at=now() where id = 1;
  insert into public.sub_log(action,detail) values ('resume', null);
  return public.sub_status();
end $$;

-- Definir une periode exacte (cas particulier)
create or replace function public.sub_set(a timestamptz, b timestamptz) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  perform public._sub_admin();
  if b <= a then raise exception 'La date de fin doit etre apres le debut.'; end if;
  insert into public.subscription (id,status,plan,start_at,end_at) values (1,'active','Personnalise',a,b)
  on conflict (id) do update set status='active', plan='Personnalise', start_at=a, end_at=b,
    suspended_at=null, left_iv=null, span_iv=null, updated_at=now();
  insert into public.sub_log(action,detail) values ('set', a::date||' -> '||b::date);
  return public.sub_status();
end $$;

revoke all on function public.sub_start(int,text), public.sub_renew(int), public.sub_suspend(),
  public.sub_resume(), public.sub_set(timestamptz,timestamptz) from public;
grant execute on function public.sub_start(int,text), public.sub_renew(int), public.sub_suspend(),
  public.sub_resume(), public.sub_set(timestamptz,timestamptz) to authenticated;

-- 4) DONNEES : lots, pesees (w), depenses (c), produits, matieres, numerotation
create table if not exists public.store (
  key        text primary key,
  data       jsonb not null default 'null'::jsonb,
  updated_at timestamptz default now(),
  updated_by uuid default auth.uid()
);
alter table public.store enable row level security;
drop policy if exists "store_lecture"   on public.store;
drop policy if exists "store_insertion" on public.store;
drop policy if exists "store_maj"       on public.store;
create policy "store_lecture" on public.store for select to authenticated
  using (public.my_role() is not null);
create policy "store_insertion" on public.store for insert to authenticated
  with check (public.my_role() in ('resp','admin') or (public.my_role() = 'op' and key = 'w'));
create policy "store_maj" on public.store for update to authenticated
  using      (public.my_role() in ('resp','admin') or (public.my_role() = 'op' and key = 'w'))
  with check (public.my_role() in ('resp','admin') or (public.my_role() = 'op' and key = 'w'));

-- Garde-fou : abonnement inactif = AUCUNE ecriture (sauf admin) ; l'operateur ajoute seulement des pesees
create or replace function public.store_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is not null and public.my_role() is distinct from 'admin' and not public.sub_ok() then
    raise exception 'Abonnement suspendu ou expire : consultation seule.';
  end if;
  new.updated_at := now();
  new.updated_by := auth.uid();
  if tg_op = 'UPDATE' and public.my_role() = 'op' and not (new.data @> old.data) then
    raise exception 'Un operateur peut seulement ajouter des pesees.';
  end if;
  return new;
end $$;
drop trigger if exists store_guard on public.store;
create trigger store_guard before insert or update on public.store
  for each row execute function public.store_guard();

-- 5) CHAT D'EQUIPE (prive a cette structure)
create table if not exists public.team_chat (
  id         bigint generated always as identity primary key,
  uid        uuid not null default auth.uid(),
  author     text,
  body       text not null check (char_length(body) between 1 and 600),
  created_at timestamptz not null default now()
);
create index if not exists team_chat_id on public.team_chat (id desc);
alter table public.team_chat enable row level security;
drop policy if exists "tc_lecture"   on public.team_chat;
drop policy if exists "tc_ecriture"  on public.team_chat;
drop policy if exists "tc_suppr"     on public.team_chat;
create policy "tc_lecture" on public.team_chat for select to authenticated using (public.my_role() is not null);
create policy "tc_ecriture" on public.team_chat for insert to authenticated
  with check (uid = auth.uid() and public.my_role() is not null and (public.sub_ok() or public.my_role() = 'admin'));
create policy "tc_suppr" on public.team_chat for delete to authenticated using (public.is_mgr());

create or replace function public.team_chat_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.uid := auth.uid();
  new.author := (select name from public.profiles where id = auth.uid());
  if exists (select 1 from public.team_chat where uid = new.uid and created_at > now() - interval '2 seconds') then
    raise exception 'Messages trop rapproches : patientez un instant.';
  end if;
  return new;
end $$;
drop trigger if exists team_chat_guard on public.team_chat;
create trigger team_chat_guard before insert on public.team_chat
  for each row execute function public.team_chat_guard();

-- 5b) FONCTIONS ADMINISTRATEUR : duree libre, mot de passe, suppression d'utilisateur
-- Duree libre : minute, heure, jour, semaine, mois
create or replace function public._sub_iv(qty int, unit text) returns interval
language plpgsql as $$
declare iv interval;
begin
  if qty is null or qty < 1 then raise exception 'Duree invalide.'; end if;
  iv := case unit
    when 'minute'  then make_interval(mins   => qty)
    when 'heure'   then make_interval(hours  => qty)
    when 'jour'    then make_interval(days   => qty)
    when 'semaine' then make_interval(weeks  => qty)
    when 'mois'    then make_interval(months => qty)
    else null end;
  if iv is null then raise exception 'Unite invalide.'; end if;
  if iv > interval '10 years' then raise exception 'Duree trop longue (10 ans maximum).'; end if;
  return iv;
end $$;

create or replace function public.sub_start_for(qty int, unit text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare iv interval; lbl text;
begin
  perform public._sub_admin();
  iv := public._sub_iv(qty, unit);
  lbl := qty || ' ' || unit || case when qty > 1 and unit <> 'mois' then 's' else '' end;
  insert into public.subscription (id,status,plan,start_at,end_at) values (1,'active',lbl,now(),now()+iv)
  on conflict (id) do update set status='active', plan=excluded.plan, start_at=excluded.start_at,
    end_at=excluded.end_at, suspended_at=null, left_iv=null, span_iv=null, updated_at=now();
  insert into public.sub_log(action,detail) values ('start', lbl);
  return public.sub_status();
end $$;

create or replace function public.sub_renew_for(qty int, unit text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r public.subscription; iv interval; lbl text;
begin
  perform public._sub_admin();
  iv := public._sub_iv(qty, unit);
  lbl := qty || ' ' || unit || case when qty > 1 and unit <> 'mois' then 's' else '' end;
  select * into r from public.subscription where id = 1 for update;
  if not found or r.status = 'pending' then return public.sub_start_for(qty, unit); end if;
  if r.status = 'suspended' then
    update public.subscription set left_iv = left_iv + iv, span_iv = left_iv + iv, plan = lbl, updated_at = now() where id = 1;
  else
    update public.subscription set start_at = now(), end_at = greatest(end_at, now()) + iv, plan = lbl, updated_at = now() where id = 1;
  end if;
  insert into public.sub_log(action,detail) values ('renew', lbl);
  return public.sub_status();
end $$;

-- Reinitialiser le mot de passe d'un utilisateur (sans e-mail)
create or replace function public.admin_set_password(uid uuid, pw text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public._sub_admin();
  if pw is null or char_length(pw) < 8 then raise exception 'Mot de passe trop court (8 caracteres minimum).'; end if;
  if not exists (select 1 from auth.users where id = uid) then raise exception 'Utilisateur introuvable.'; end if;
  update auth.users
     set encrypted_password = crypt(pw, gen_salt('bf', 10)),
         email_confirmed_at = coalesce(email_confirmed_at, now()),
         updated_at = now()
   where id = uid;
  begin delete from auth.sessions where user_id = uid; exception when others then null; end;
  begin delete from auth.refresh_tokens where user_id::text = uid::text; exception when others then null; end;
  insert into public.sub_log(action,detail) values ('password', (select email from public.profiles where id = uid));
end $$;

-- Supprimer un utilisateur (ses lots et pesees restent dans la base)
create or replace function public.admin_delete_user(uid uuid) returns void
language plpgsql security definer set search_path = public as $$
declare em text;
begin
  perform public._sub_admin();
  if uid = auth.uid() then raise exception 'Vous ne pouvez pas supprimer votre propre compte.'; end if;
  select email into em from auth.users where id = uid;
  if em is null then raise exception 'Utilisateur introuvable.'; end if;
  delete from public.invites where email = lower(em);
  delete from auth.users where id = uid;   -- le profil est supprime en cascade
  insert into public.sub_log(action,detail) values ('delete', em);
end $$;

revoke all on function public._sub_iv(int,text), public.sub_start_for(int,text), public.sub_renew_for(int,text),
  public.admin_set_password(uuid,text), public.admin_delete_user(uuid) from public;
grant execute on function public.sub_start_for(int,text), public.sub_renew_for(int,text),
  public.admin_set_password(uuid,text), public.admin_delete_user(uuid) to authenticated;

-- ============================================================
-- 6) PREMIERS COMPTES (a MODIFIER avant d'executer) :
--    - le Responsable de la structure
--    - l'administrateur NSBIO Tech (vous) : seul a piloter l'abonnement
--    Le resultat affiche le CODE D'ACTIVATION de chacun.
--    Ensuite chacun ouvre l'application > "Activer mon compte" > e-mail + code + mot de passe.
-- ============================================================
insert into public.invites (email, name, role, code) values
  ('responsable@exemple.com', 'Responsable', 'resp',  upper(substr(md5(random()::text), 1, 8))),
  ('admin@nsbio.exemple',     'NSBIO Tech',  'admin', upper(substr(md5(random()::text), 1, 8)))
on conflict (email) do nothing;
select email, role, code as "code_activation" from public.invites order by created_at;
