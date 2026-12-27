-- Assistants Room: admin invites + room membership hardening.
-- Review in Supabase SQL Editor before applying. No secret values here.
-- Current frontend remains compatible with the existing messages body-prefix
-- rooms; room_id below is the staged replacement for strict per-room RLS.

alter table public.room_participants
  add column if not exists role text not null default 'assistant'
    check (role in ('owner','leader','assistant','viewer')),
  add column if not exists disabled boolean not null default false,
  add column if not exists last_seen_at timestamptz;

update public.room_participants set role = 'owner' where is_owner;

create table if not exists public.rooms (
  id uuid primary key default gen_random_uuid(),
  slug text unique not null,
  title text not null,
  assistant_id uuid references public.assistants(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.room_members (
  room_id uuid not null references public.rooms(id) on delete cascade,
  user_id uuid not null references public.room_participants(user_id) on delete cascade,
  can_read boolean not null default true,
  can_write boolean not null default true,
  primary key (room_id, user_id)
);

create table if not exists public.room_invites (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.room_participants(user_id) on delete cascade,
  token_hash text unique not null,
  expires_at timestamptz not null,
  used_at timestamptz,
  revoked_at timestamptz,
  created_by uuid references public.room_participants(user_id),
  created_at timestamptz not null default now()
);

create table if not exists public.admin_audit_log (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid references public.room_participants(user_id),
  action text not null,
  target_id uuid,
  result text not null default 'ok',
  created_at timestamptz not null default now()
);

alter table public.messages add column if not exists room_id uuid references public.rooms(id);
insert into public.rooms (slug, title) values ('general', 'الغرفة العامة')
on conflict (slug) do nothing;
update public.messages
set room_id = (select id from public.rooms where slug = 'general')
where room_id is null and body not like '【غرفة %';

alter table public.rooms enable row level security;
alter table public.room_members enable row level security;
alter table public.room_invites enable row level security;
alter table public.admin_audit_log enable row level security;

-- Invites/audit are service-role only (Edge Function). No anon/authenticated
-- policies are created for them, so RLS denies direct client access.
revoke all on public.room_invites, public.admin_audit_log from anon, authenticated;

drop policy if exists "members read rooms" on public.rooms;
create policy "members read rooms" on public.rooms for select to authenticated
using (exists (
  select 1 from public.room_members m
  join public.room_participants p on p.user_id = m.user_id
  where m.room_id = rooms.id and m.user_id = auth.uid()
    and m.can_read and not p.disabled
) or exists (
  select 1 from public.room_participants p
  where p.user_id = auth.uid() and p.is_owner and not p.disabled
));

drop policy if exists "own memberships" on public.room_members;
create policy "own memberships" on public.room_members for select to authenticated
using (user_id = auth.uid());

-- Replace broad message policies only after every message has room_id and
-- room_members is populated for Ashraf/Mira/Yasmin. Kept commented to avoid
-- locking the live room during a partial migration:
-- drop policy if exists "authenticated read messages" on public.messages;
-- create policy "members read messages" on public.messages for select
-- to authenticated using (exists (
--   select 1 from public.room_members m
--   join public.room_participants p on p.user_id = m.user_id
--   where m.room_id = messages.room_id and m.user_id = auth.uid()
--     and m.can_read and not p.disabled
-- ));
-- The existing trigger/policy must also force author_name/assistant_id from
-- room_participants and reject disabled/non-participant writers.

-- Realtime (safe to run if already added may error; check publication first):
-- alter publication supabase_realtime add table public.messages;

-- ================= Web Push subscriptions =================
-- One row per browser/device. Written by the send-push Edge Function
-- (service role, identity from JWT); RLS below also lets a signed-in
-- participant manage only their own rows directly.
create table if not exists public.push_subscriptions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.room_participants(user_id) on delete cascade,
  endpoint text unique not null,
  p256dh text not null,
  auth text not null,
  user_agent text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists push_subscriptions_user_idx
  on public.push_subscriptions (user_id);

-- Dedupe: client invoke + DB webhook may both fire for one message;
-- first claim wins, second is skipped.
create table if not exists public.push_log (
  message_id text primary key, -- text: works whether messages.id is uuid or bigint
  created_at timestamptz not null default now()
);

alter table public.push_subscriptions enable row level security;
alter table public.push_log enable row level security;

revoke all on public.push_subscriptions, public.push_log from anon;
revoke all on public.push_log from authenticated;
grant select, insert, update, delete on public.push_subscriptions to authenticated;
grant select, insert, update, delete on public.push_subscriptions, public.push_log to service_role;

drop policy if exists "own push subscriptions" on public.push_subscriptions;
create policy "own push subscriptions" on public.push_subscriptions
  for all to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid());

-- Self-provisioned VAPID keys + webhook secret for send-push.
-- service_role only: RLS on, no anon/authenticated policies or grants.
create table if not exists public.push_config (
  id int primary key check (id = 1),
  vapid_public_key text not null,
  vapid_private_key text not null,
  webhook_secret text not null,
  created_at timestamptz not null default now()
);
alter table public.push_config enable row level security;
revoke all on public.push_config from anon, authenticated;
grant select, insert, update, delete on public.push_config to service_role;

-- Android FCM device tokens, one row per device, bound to the participant.
create table if not exists public.fcm_tokens (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.room_participants(user_id) on delete cascade,
  token text unique not null,
  updated_at timestamptz not null default now()
);
create index if not exists fcm_tokens_user_idx on public.fcm_tokens (user_id);
alter table public.fcm_tokens enable row level security;
revoke all on public.fcm_tokens from anon, authenticated;
grant select, insert, update, delete on public.fcm_tokens to service_role;

-- Firebase service account (moved here by send-push from private storage).
alter table public.push_config
  add column if not exists fcm_service_account jsonb;

-- Private bucket for the one-time service-account upload.
insert into storage.buckets (id, name, public)
values ('private-config', 'private-config', false)
on conflict (id) do nothing;
