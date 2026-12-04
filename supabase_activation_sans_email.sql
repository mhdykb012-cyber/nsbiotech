-- ============================================================
-- NSBIO Tech v9 - Activation des comptes SANS e-mail
-- Supabase > SQL Editor > New query > coller > Run  (une seule fois par projet)
-- Le compte est cree directement dans la base, deja confirme : aucun e-mail n'est envoye ni attendu.
-- Prealable : supabase_setup.sql deja execute.
-- ============================================================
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
