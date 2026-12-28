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

-- ================= Per-participant webhooks =================
-- For assistants with no phone/browser push (e.g. Yasmin): room messages
-- are POSTed, HMAC-signed, to an HTTPS endpoint the participant registers.
-- service_role only: the secret must never be readable from the client;
-- the send-push function returns it exactly once, to its owner, at set time.
create table if not exists public.webhook_endpoints (
  user_id uuid primary key references public.room_participants(user_id) on delete cascade,
  url text not null,
  secret text not null,
  enabled boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.webhook_deliveries (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.room_participants(user_id) on delete cascade,
  message_id text not null,
  event text not null default 'room.message',
  status text not null default 'pending' check (status in ('pending','sent','failed')),
  http_status int,
  error text not null default '',
  created_at timestamptz not null default now(),
  unique (user_id, message_id, event)
);
create index if not exists webhook_deliveries_user_idx
  on public.webhook_deliveries (user_id, created_at desc);
alter table public.webhook_endpoints enable row level security;
alter table public.webhook_deliveries enable row level security;
revoke all on public.webhook_endpoints, public.webhook_deliveries from anon, authenticated;
grant select, insert, update, delete on public.webhook_endpoints, public.webhook_deliveries to service_role;

-- ================= Managed notification inbox =================
-- For participants with no public HTTPS receiver (e.g. Yasmin): the same
-- HMAC-signed event payload as the webhook is stored server-side instead
-- of POSTed; the owner polls it outbound, authenticated as themselves,
-- via send-push actions inbox_poll / inbox_ack. At-least-once: a row
-- stays pending until acked_at is set. service_role only: the secret and
-- stored payloads are never readable directly from the client.
create table if not exists public.inbox_subscriptions (
  user_id uuid primary key references public.room_participants(user_id) on delete cascade,
  secret text not null,
  enabled boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.notification_inbox (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.room_participants(user_id) on delete cascade,
  message_id text not null,
  event text not null default 'room.message',
  raw_body text not null,
  signed_timestamp text not null,
  signature text not null,
  created_at timestamptz not null default now(),
  acked_at timestamptz,
  unique (user_id, message_id, event)
);
create index if not exists notification_inbox_pending_idx
  on public.notification_inbox (user_id, created_at)
  where acked_at is null;
alter table public.inbox_subscriptions enable row level security;
alter table public.notification_inbox enable row level security;
revoke all on public.inbox_subscriptions, public.notification_inbox from anon, authenticated;
grant select, insert, update, delete on public.inbox_subscriptions, public.notification_inbox to service_role;

-- ================= Notice-style work items =================
-- Page per job (brief/plan steps/updates/files/status), «مستني ردك» =
-- status waiting_reply, reported != verified, per-assistant permissions.
-- Least privilege first: default scope 'assigned', plan_change 'ask'.
create table if not exists public.assistant_permissions (
  user_id uuid primary key references public.room_participants(user_id) on delete cascade,
  access_level text not null default 'edit' check (access_level in ('read','edit','full')),
  scope text not null default 'assigned' check (scope in ('assigned','all')),
  plan_change text not null default 'ask' check (plan_change in ('ask','allow','forbidden')),
  updated_by uuid references public.room_participants(user_id),
  updated_at timestamptz not null default now()
);
create table if not exists public.work_items (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  brief text not null default '',
  status text not null default 'new'
    check (status in ('new','doing','waiting_reply','blocked','done_reported','done_verified')),
  assignee_id uuid references public.room_participants(user_id),
  created_by uuid not null references public.room_participants(user_id),
  reported_by uuid references public.room_participants(user_id),
  reported_at timestamptz,
  verified_by uuid references public.room_participants(user_id),
  verified_at timestamptz,
  due_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.work_steps (
  id uuid primary key default gen_random_uuid(),
  item_id uuid not null references public.work_items(id) on delete cascade,
  title text not null,
  status text not null default 'todo'
    check (status in ('todo','doing','waiting_reply','blocked','done_reported','done_verified')),
  assignee_id uuid references public.room_participants(user_id),
  position int not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.work_updates (
  id uuid primary key default gen_random_uuid(),
  item_id uuid not null references public.work_items(id) on delete cascade,
  author_id uuid not null references public.room_participants(user_id),
  kind text not null default 'update'
    check (kind in ('update','question','decision','file','done_report','verification')),
  body text not null default '',
  file_name text not null default '',
  file_url text not null default '',
  created_at timestamptz not null default now()
);
create index if not exists work_items_status_idx on public.work_items (status, updated_at desc);
create index if not exists work_steps_item_idx on public.work_steps (item_id, position);
create index if not exists work_updates_item_idx on public.work_updates (item_id, created_at);
alter table public.assistant_permissions enable row level security;
alter table public.work_items enable row level security;
alter table public.work_steps enable row level security;
alter table public.work_updates enable row level security;
revoke all on public.assistant_permissions, public.work_items, public.work_steps, public.work_updates from anon;
grant select, insert, update, delete on public.assistant_permissions, public.work_items, public.work_steps, public.work_updates to authenticated, service_role;

create or replace function public.room_is_leader() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.room_participants p
    where p.user_id = auth.uid() and not p.disabled and (p.is_owner or p.role = 'leader'));
$$;
create or replace function public.can_see_work_item(item public.work_items) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.room_participants p where p.user_id = auth.uid() and not p.disabled)
    and (public.room_is_leader()
      or item.assignee_id = auth.uid() or item.created_by = auth.uid()
      or exists (select 1 from public.assistant_permissions ap
                 where ap.user_id = auth.uid() and ap.scope = 'all'));
$$;

drop policy if exists "own or leader permissions" on public.assistant_permissions;
create policy "own or leader permissions" on public.assistant_permissions
  for select to authenticated using (user_id = auth.uid() or public.room_is_leader());
drop policy if exists "owner sets permissions" on public.assistant_permissions;
create policy "owner sets permissions" on public.assistant_permissions
  for all to authenticated
  using (exists (select 1 from public.room_participants p where p.user_id = auth.uid() and p.is_owner and not p.disabled))
  with check (exists (select 1 from public.room_participants p where p.user_id = auth.uid() and p.is_owner and not p.disabled));

drop policy if exists "see work items" on public.work_items;
create policy "see work items" on public.work_items for select to authenticated
  using (public.can_see_work_item(work_items));
drop policy if exists "create work items" on public.work_items;
create policy "create work items" on public.work_items for insert to authenticated
  with check (created_by = auth.uid()
    and exists (select 1 from public.room_participants p where p.user_id = auth.uid() and not p.disabled and p.role <> 'viewer'));
drop policy if exists "edit work items" on public.work_items;
create policy "edit work items" on public.work_items for update to authenticated
  using (public.can_see_work_item(work_items)
    and (public.room_is_leader() or coalesce(
      (select ap.access_level from public.assistant_permissions ap where ap.user_id = auth.uid()), 'edit') <> 'read'))
  with check (public.can_see_work_item(work_items));
drop policy if exists "delete work items" on public.work_items;
create policy "delete work items" on public.work_items for delete to authenticated
  using (public.room_is_leader());

drop policy if exists "see work steps" on public.work_steps;
create policy "see work steps" on public.work_steps for select to authenticated
  using (exists (select 1 from public.work_items w where w.id = item_id and public.can_see_work_item(w)));
-- Changing the plan (add/remove steps) needs plan_change='allow' or leader;
-- marking a step's status only needs edit access on the job.
drop policy if exists "edit work steps" on public.work_steps;
drop policy if exists "plan work steps" on public.work_steps;
create policy "plan work steps" on public.work_steps for insert to authenticated
  with check (exists (select 1 from public.work_items w where w.id = item_id and public.can_see_work_item(w))
    and (public.room_is_leader() or coalesce(
      (select ap.plan_change from public.assistant_permissions ap where ap.user_id = auth.uid()), 'ask') = 'allow'));
drop policy if exists "delete work steps" on public.work_steps;
create policy "delete work steps" on public.work_steps for delete to authenticated
  using (public.room_is_leader() or coalesce(
      (select ap.plan_change from public.assistant_permissions ap where ap.user_id = auth.uid()), 'ask') = 'allow');
drop policy if exists "step status" on public.work_steps;
create policy "step status" on public.work_steps for update to authenticated
  using (exists (select 1 from public.work_items w where w.id = item_id and public.can_see_work_item(w)))
  with check (exists (select 1 from public.work_items w where w.id = item_id and public.can_see_work_item(w)));

drop policy if exists "see work updates" on public.work_updates;
create policy "see work updates" on public.work_updates for select to authenticated
  using (exists (select 1 from public.work_items w where w.id = item_id and public.can_see_work_item(w)));
drop policy if exists "add work updates" on public.work_updates;
create policy "add work updates" on public.work_updates for insert to authenticated
  with check (author_id = auth.uid()
    and exists (select 1 from public.work_items w where w.id = item_id and public.can_see_work_item(w)));

-- Reported != verified, enforced server-side: only owner/leader (and never
-- the reporter) may set done_verified; done_reported stamps the reporter.
create or replace function public.work_item_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.updated_at := now();
  if new.status = 'done_reported' and old.status is distinct from 'done_reported' then
    new.reported_by := auth.uid(); new.reported_at := now();
    new.verified_by := null; new.verified_at := null;
  end if;
  if new.status = 'done_verified' and old.status is distinct from 'done_verified' then
    if not public.room_is_leader() then
      raise exception 'التحقق لأشرف/القائد بس — «خلصت» من المساعد مُبلَّغة مش متحقق منها';
    end if;
    if new.reported_by = auth.uid() then
      raise exception 'اللي بلّغ ما يتحققش من بلاغه بنفسه';
    end if;
    new.verified_by := auth.uid(); new.verified_at := now();
  end if;
  return new;
end $$;
drop trigger if exists work_item_guard_trg on public.work_items;
create trigger work_item_guard_trg before update on public.work_items
  for each row execute function public.work_item_guard();

-- ================= Assistant personal photos (avatars) =================
-- Rule (Ashraf, 2026-12-28): every assistant/AI who enters the room puts
-- their own personal photo; it becomes their icon in messages and the room
-- list so each is distinct. One row per account: the owner writes only
-- their own row, every signed-in participant reads all rows. The photo is
-- a small square JPEG data URL produced client-side (256px), capped here,
-- or a direct https image URL the owner pasted in settings (Yasmin's route
-- when she cannot upload a file), capped at 2000 chars.
-- Run this section in Supabase SQL Editor (project assistants-room).
create table if not exists public.assistant_avatars (
  user_id uuid primary key references public.room_participants(user_id) on delete cascade,
  display_name text not null,
  avatar_data text not null check (
    (char_length(avatar_data) <= 120000
      and avatar_data like 'data:image/jpeg;base64,%')
    or (char_length(avatar_data) <= 2000
      and avatar_data like 'https://%')),
  updated_at timestamptz not null default now()
);
-- If the table was created earlier with the data-URL-only check, widen it.
alter table public.assistant_avatars
  drop constraint if exists assistant_avatars_avatar_data_check;
alter table public.assistant_avatars
  add constraint assistant_avatars_avatar_data_check check (
    (char_length(avatar_data) <= 120000
      and avatar_data like 'data:image/jpeg;base64,%')
    or (char_length(avatar_data) <= 2000
      and avatar_data like 'https://%'));
alter table public.assistant_avatars enable row level security;
drop policy if exists "participants read avatars" on public.assistant_avatars;
create policy "participants read avatars" on public.assistant_avatars
  for select to authenticated
  using (exists (select 1 from public.room_participants p
                 where p.user_id = auth.uid() and not p.disabled));
drop policy if exists "own avatar insert" on public.assistant_avatars;
create policy "own avatar insert" on public.assistant_avatars
  for insert to authenticated
  with check (user_id = auth.uid()
    and exists (select 1 from public.room_participants p
                where p.user_id = auth.uid() and not p.disabled
                  and p.display_name = display_name));
drop policy if exists "own avatar update" on public.assistant_avatars;
create policy "own avatar update" on public.assistant_avatars
  for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid()
    and exists (select 1 from public.room_participants p
                where p.user_id = auth.uid() and not p.disabled
                  and p.display_name = display_name));
drop policy if exists "own avatar delete" on public.assistant_avatars;
create policy "own avatar delete" on public.assistant_avatars
  for delete to authenticated
  using (user_id = auth.uid());

-- ================= AI connectors (ChatGPT/Gemini/Claude/any) =================
-- Ashraf (2026-12-28): "تقدر تحطي ChatGPT تقدر تحطي Gemini تقدر تحطي أي
-- حاجة" + solve the notification problem first. For API AIs the server
-- wakes the model itself (ai-bridge Edge Function) — no polling, no
-- manual pull, no public receiver. The owner's API key lives ONLY here,
-- service-role-only (RLS on, no anon/authenticated policies or grants);
-- no action ever returns it. Run this section once in Supabase SQL Editor.
create table if not exists public.ai_connectors (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references public.room_participants(user_id) on delete cascade,
  assistant_id uuid references public.assistants(id) on delete set null,
  display_name text not null unique,
  provider text not null check (provider in ('openai','gemini','anthropic','openai_compatible')),
  model text not null,
  base_url text,
  api_key text not null,
  trigger_mode text not null default 'mention' check (trigger_mode in ('mention','room','all')),
  system_prompt text,
  enabled boolean not null default true,
  last_status text not null default '',
  last_error text not null default '',
  last_reply_at timestamptz,
  created_by uuid references public.room_participants(user_id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.ai_reply_log (
  id uuid primary key default gen_random_uuid(),
  connector_id uuid not null references public.ai_connectors(id) on delete cascade,
  message_id text not null,
  status text not null default 'pending' check (status in ('pending','sent','failed')),
  error text not null default '',
  created_at timestamptz not null default now(),
  unique (connector_id, message_id)
);
create index if not exists ai_reply_log_connector_idx
  on public.ai_reply_log (connector_id, created_at desc);
alter table public.ai_connectors enable row level security;
alter table public.ai_reply_log enable row level security;
revoke all on public.ai_connectors, public.ai_reply_log from anon, authenticated;
grant select, insert, update, delete on public.ai_connectors, public.ai_reply_log to service_role;

-- ================= Room attachments (images/files) =================
-- Ashraf (2026-12-28): attachments must be uploadable in the room, so
-- designs/files no longer need relaying through his main chat. Files live
-- in a PRIVATE bucket; there is no public URL. The send-push Edge Function
-- (service role) self-provisions the bucket on first upload, issues a
-- signed upload URL bound to "<user_id>/<uuid>-<name>" (10 MB cap), and
-- issues 10-minute signed download/preview URLs only to the uploader or
-- to a participant who may see the room of a message referencing the
-- path (general = all participants, private = its assistant + owner).
-- The message body carries one metadata line per attachment:
--   【مرفق】{"path":"...","name":"...","type":"...","size":123}
-- No anon/authenticated storage policies are created: direct client
-- access to the bucket stays denied; signed URLs are the only route.
-- This insert is documentation/idempotence if the schema is run by hand;
-- the function creates the bucket itself when missing.
insert into storage.buckets (id, name, public, file_size_limit)
values ('room-attachments', 'room-attachments', false, 10485760)
on conflict (id) do nothing;
