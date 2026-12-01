-- ============================================================
-- NSBIO Tech - CHAT PUBLIC (salons communs a toutes les structures)
-- A executer dans UN SEUL projet Supabase PARTAGE, distinct des projets des structures.
-- Prealable : Authentication > Providers > cochez "Allow anonymous sign-ins".
-- Puis renseignez COMMUNITY_URL et COMMUNITY_KEY dans config.js de chaque structure.
-- ============================================================
create table if not exists public.messages (
  id         bigint generated always as identity primary key,
  room       text not null check (room in ('general','astuces','marche','aide')),
  uid        uuid not null default auth.uid(),
  author     text not null check (char_length(author) between 1 and 40),
  org        text check (char_length(org) <= 60),
  body       text not null check (char_length(body) between 1 and 600),
  flags      int  not null default 0,
  hidden     boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists messages_room_id on public.messages (room, id desc);
create table if not exists public.banned (uid uuid primary key, reason text, created_at timestamptz default now());
create table if not exists public.flags  (message_id bigint, uid uuid, primary key (message_id, uid));
alter table public.messages enable row level security;
alter table public.banned   enable row level security;
alter table public.flags    enable row level security;

drop policy if exists "msg_lecture" on public.messages;
drop policy if exists "msg_ecriture" on public.messages;
create policy "msg_lecture" on public.messages for select to authenticated using (not hidden);
create policy "msg_ecriture" on public.messages for insert to authenticated
  with check (uid = auth.uid() and not exists (select 1 from public.banned b where b.uid = auth.uid()));

create or replace function public.messages_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.uid := auth.uid(); new.flags := 0; new.hidden := false;
  if exists (select 1 from public.messages where uid = new.uid and created_at > now() - interval '3 seconds') then
    raise exception 'Trop rapide : patientez quelques secondes.';
  end if;
  return new;
end $$;
drop trigger if exists messages_guard on public.messages;
create trigger messages_guard before insert on public.messages
  for each row execute function public.messages_guard();

-- Signalement : 3 signalements differents masquent automatiquement le message
create or replace function public.flag_message(mid bigint) returns void
language plpgsql security definer set search_path = public as $$
begin
  insert into public.flags (message_id, uid) values (mid, auth.uid()) on conflict do nothing;
  update public.messages m set flags = (select count(*) from public.flags f where f.message_id = mid),
    hidden = (select count(*) from public.flags f where f.message_id = mid) >= 3 where m.id = mid;
end $$;
revoke all on function public.flag_message(bigint) from public;
grant execute on function public.flag_message(bigint) to authenticated;

-- Moderation (Table Editor ou SQL) :
--   update public.messages set hidden = true where id = 123;
--   insert into public.banned (uid, reason) select uid, 'spam' from public.messages where id = 123;
