-- ============================================================
-- NSBIO Tech v9.1 - Mise a jour de la base (a executer UNE fois, apres supabase_setup.sql)
-- Ajoute : duree d'abonnement libre (meme 1 minute), reinitialisation de mot de passe
--          et suppression d'utilisateur (administrateur NSBIO Tech uniquement).
-- Supabase > SQL Editor > New query > coller > Run. Reexecutable sans risque.
-- ============================================================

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
