-- Run once in Supabase SQL Editor, project assistants-room.
-- Idempotent. This is the 2026-12-29 section of schema.sql, extracted
-- so Ashraf does not need to rerun the whole historical schema.

-- ================= Sanadak hardening 2026-12-29 =================
-- Run this whole section once in Supabase SQL Editor for project
-- assistants-room. It is idempotent. It turns the textual private-room
-- prefix into real rooms/memberships, forces message identity from
-- auth.uid(), closes broad message reading, binds attachments to rooms,
-- adds idempotent message ids, and creates the notification outbox.
-- Unknown private messages stay room_id=null (owner-only by policy),
-- never silently exposed as general.

alter table public.messages
  add column if not exists author_user_id uuid
    references public.room_participants(user_id),
  add column if not exists client_message_id text,
  add column if not exists seq bigint generated always as identity;

create unique index if not exists messages_client_message_id_uidx
  on public.messages (client_message_id)
  where client_message_id is not null;
create unique index if not exists messages_seq_uidx
  on public.messages (seq);
create index if not exists messages_room_created_idx
  on public.messages (room_id, created_at desc);
create index if not exists messages_author_created_idx
  on public.messages (author_user_id, created_at desc);

alter table public.ai_reply_log
  add column if not exists reply_message_id text,
  add column if not exists attempts integer not null default 0,
  add column if not exists next_attempt_at timestamptz;

-- One private room per assistant, keyed by immutable assistant id.
insert into public.rooms (slug, title, assistant_id)
select 'assistant-' || a.id::text, 'غرفة ' || a.name, a.id
from public.assistants a
on conflict (slug) do update
  set title = excluded.title, assistant_id = excluded.assistant_id;

insert into public.rooms (slug, title)
values ('general', 'الغرفة العامة')
on conflict (slug) do nothing;

-- Memberships: everyone active in general; owner everywhere; each
-- assistant only in their own private room. A leader does not silently
-- gain another assistant's private room.
insert into public.room_members (room_id, user_id, can_read, can_write)
select r.id, p.user_id, true, p.role <> 'viewer'
from public.rooms r
cross join public.room_participants p
where r.slug = 'general' and not p.disabled
on conflict (room_id, user_id) do update
  set can_read = true, can_write = excluded.can_write;

insert into public.room_members (room_id, user_id, can_read, can_write)
select r.id, p.user_id, true, true
from public.rooms r
join public.room_participants p
  on p.is_owner or p.assistant_id = r.assistant_id
where r.assistant_id is not null and not p.disabled
on conflict (room_id, user_id) do update
  set can_read = true, can_write = true;

-- Backfill author and room from exact existing names/prefixes.
update public.messages m
set author_user_id = p.user_id
from public.room_participants p
where m.author_user_id is null and p.display_name = m.author_name;

update public.messages m
set room_id = r.id
from public.rooms r
join public.assistants a on a.id = r.assistant_id
where m.room_id is null
  and m.body like '【غرفة ' || a.name || '】%';

update public.messages
set room_id = (select id from public.rooms where slug = 'general')
where room_id is null and body not like '【غرفة %';

create or replace function public.sanadak_is_active_participant()
returns boolean
language sql stable security definer set search_path = public
as $$
  select exists (
    select 1 from public.room_participants p
    where p.user_id = auth.uid() and not p.disabled
  );
$$;

create or replace function public.sanadak_is_owner_or_leader()
returns boolean
language sql stable security definer set search_path = public
as $$
  select exists (
    select 1 from public.room_participants p
    where p.user_id = auth.uid() and not p.disabled
      and (p.is_owner or p.role in ('owner', 'leader'))
  );
$$;

create or replace function public.sanadak_can_access_room(
  target_room uuid, need_write boolean default false
)
returns boolean
language sql stable security definer set search_path = public
as $$
  select exists (
    select 1
    from public.room_participants p
    left join public.room_members m
      on m.room_id = target_room and m.user_id = p.user_id
    where p.user_id = auth.uid() and not p.disabled
      and (
        p.is_owner
        or (m.can_read and (not need_write or m.can_write))
      )
  );
$$;

revoke all on function public.sanadak_is_active_participant() from public;
revoke all on function public.sanadak_is_owner_or_leader() from public;
revoke all on function public.sanadak_can_access_room(uuid, boolean) from public;
grant execute on function public.sanadak_is_active_participant() to authenticated, service_role;
grant execute on function public.sanadak_is_owner_or_leader() to authenticated, service_role;
grant execute on function public.sanadak_can_access_room(uuid, boolean) to authenticated, service_role;

-- Message guard: authenticated identity and room are server-derived.
create or replace function public.sanadak_guard_message()
returns trigger
language plpgsql security definer set search_path = public
as $$
declare
  me public.room_participants%rowtype;
  target_room uuid;
  prefix_name text;
begin
  if length(coalesce(new.body, '')) = 0 or length(new.body) > 20000 then
    raise exception 'invalid message body';
  end if;

  if auth.uid() is not null then
    select * into me from public.room_participants
    where user_id = auth.uid() and not disabled;
    if not found then raise exception 'participant unavailable'; end if;
    new.author_user_id := me.user_id;
    new.author_name := me.display_name;
    new.assistant_id := me.assistant_id;
  else
    -- Service-role AI inserts must name a real enabled participant.
    select * into me from public.room_participants
    where display_name = new.author_name and not disabled;
    if not found then raise exception 'unknown message author'; end if;
    new.author_user_id := me.user_id;
    new.assistant_id := me.assistant_id;
  end if;

  if new.body like '【غرفة %】%' then
    prefix_name := split_part(split_part(new.body, '【غرفة ', 2), '】', 1);
    select r.id into target_room
    from public.rooms r
    join public.assistants a on a.id = r.assistant_id
    where a.name = prefix_name;
    if target_room is null then raise exception 'unknown private room'; end if;
    new.room_id := target_room;
  elsif new.room_id is null then
    select id into new.room_id from public.rooms where slug = 'general';
  end if;

  if auth.uid() is not null
     and not public.sanadak_can_access_room(new.room_id, true) then
    raise exception 'cannot write to this room';
  end if;
  return new;
end;
$$;

drop trigger if exists sanadak_guard_message on public.messages;
create trigger sanadak_guard_message
before insert on public.messages
for each row execute function public.sanadak_guard_message();

-- Participant self-update cannot change role/owner/disabled/identity.
create or replace function public.sanadak_guard_participant()
returns trigger
language plpgsql security definer set search_path = public
as $$
begin
  if auth.uid() is not null and not public.sanadak_is_owner_or_leader() then
    new.user_id := old.user_id;
    new.display_name := old.display_name;
    new.assistant_id := old.assistant_id;
    new.is_owner := old.is_owner;
    new.role := old.role;
    new.disabled := old.disabled;
  end if;
  return new;
end;
$$;
drop trigger if exists sanadak_guard_participant on public.room_participants;
create trigger sanadak_guard_participant
before update on public.room_participants
for each row execute function public.sanadak_guard_participant();

-- Replace every permissive legacy policy on the core tables.
do $$
declare pol record;
begin
  for pol in
    select schemaname, tablename, policyname
    from pg_policies
    where schemaname = 'public'
      and tablename in ('messages', 'room_participants', 'assistants')
  loop
    execute format('drop policy if exists %I on %I.%I',
      pol.policyname, pol.schemaname, pol.tablename);
  end loop;
end;
$$;

alter table public.messages enable row level security;
alter table public.room_participants enable row level security;
alter table public.assistants enable row level security;
revoke all on public.messages, public.room_participants, public.assistants
  from anon;
revoke insert, update, delete on public.messages from authenticated;
grant select, insert on public.messages to authenticated;
grant select, update on public.room_participants to authenticated;
grant select on public.assistants to authenticated;
grant select, insert, update, delete
  on public.messages, public.room_participants, public.assistants
  to service_role;

create policy "members read messages" on public.messages
  for select to authenticated
  using (
    (room_id is not null and public.sanadak_can_access_room(room_id, false))
    or (room_id is null and exists (
      select 1 from public.room_participants p
      where p.user_id = auth.uid() and p.is_owner and not p.disabled
    ))
  );
create policy "members insert messages" on public.messages
  for insert to authenticated
  with check (author_user_id = auth.uid());

create policy "participants read active" on public.room_participants
  for select to authenticated
  using (user_id = auth.uid() or (
    not disabled and public.sanadak_is_active_participant()
  ));
create policy "participant updates self" on public.room_participants
  for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid());

create policy "participants read assistants" on public.assistants
  for select to authenticated
  using (public.sanadak_is_active_participant());
alter table public.messages replica identity full;

-- Attachment binding: download authorization follows the bound room,
-- not a forgeable message reference.
create table if not exists public.room_attachments (
  path text primary key,
  owner_id uuid not null references public.room_participants(user_id) on delete cascade,
  room text not null,
  file_name text not null,
  file_type text not null default '',
  file_size bigint not null check (file_size >= 0 and file_size <= 10485760),
  created_at timestamptz not null default now()
);
alter table public.room_attachments enable row level security;
revoke all on public.room_attachments from anon, authenticated;
grant select, insert, update, delete on public.room_attachments to service_role;

-- Notification outbox: one row per message x channel x destination.
-- Postgres is the source of truth; push/webhook/inbox are wake hints.
create table if not exists public.notification_outbox (
  id uuid primary key default gen_random_uuid(),
  event_id uuid not null default gen_random_uuid(),
  message_id text not null,
  recipient_user_id uuid references public.room_participants(user_id) on delete cascade,
  channel text not null check (channel in ('web_push','fcm','webhook','inbox','ai_bridge')),
  destination_key text not null,
  payload jsonb not null default '{}'::jsonb,
  status text not null default 'pending'
    check (status in ('pending','processing','sent','failed','dead','skipped')),
  attempts integer not null default 0,
  max_attempts integer not null default 8,
  next_attempt_at timestamptz not null default now(),
  locked_at timestamptz,
  locked_by text,
  lease_expires_at timestamptz,
  last_error_code text not null default '',
  last_http_status integer,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  sent_at timestamptz,
  dead_at timestamptz,
  dead_reason text not null default '',
  unique (message_id, channel, destination_key)
);
create index if not exists notification_outbox_due_idx
  on public.notification_outbox (status, next_attempt_at);
create index if not exists notification_outbox_recipient_idx
  on public.notification_outbox (recipient_user_id, created_at desc);
alter table public.notification_outbox enable row level security;
revoke all on public.notification_outbox from anon, authenticated;
grant select, insert, update, delete on public.notification_outbox to service_role;

create or replace function public.claim_notification_outbox(
  batch_limit integer default 50,
  worker_id text default 'worker',
  lease_seconds integer default 180
)
returns setof public.notification_outbox
language sql security definer set search_path = public
as $$
  update public.notification_outbox o
  set status = 'processing',
      locked_at = now(),
      locked_by = worker_id,
      lease_expires_at = now() + make_interval(secs => lease_seconds),
      attempts = o.attempts + 1,
      updated_at = now()
  where o.id in (
    select id from public.notification_outbox
    where (
      status in ('pending', 'failed') and next_attempt_at <= now()
    ) or (
      status = 'processing' and lease_expires_at < now()
    )
    order by next_attempt_at, created_at
    for update skip locked
    limit greatest(1, least(batch_limit, 100))
  )
  returning o.*;
$$;
revoke all on function public.claim_notification_outbox(integer, text, integer)
  from public, anon, authenticated;
grant execute on function public.claim_notification_outbox(integer, text, integer)
  to service_role;

-- Work guards: reported is not verified, verifier is never reporter,
-- file links are https only, and authorship is server-derived.
create or replace function public.sanadak_guard_work_item()
returns trigger
language plpgsql security definer set search_path = public
as $$
declare leader boolean := public.sanadak_is_owner_or_leader();
begin
  if tg_op = 'INSERT' then
    if auth.uid() is not null then new.created_by := auth.uid(); end if;
    new.reported_by := null;
    new.reported_at := null;
    new.verified_by := null;
    new.verified_at := null;
    return new;
  end if;
  new.id := old.id;
  new.created_by := old.created_by;
  new.created_at := old.created_at;
  if auth.uid() is null then return new; end if;

  if (new.title, new.brief, new.assignee_id, new.due_at)
     is distinct from
     (old.title, old.brief, old.assignee_id, old.due_at)
     and not leader and auth.uid() <> old.created_by then
    raise exception 'only creator or leader can edit work fields';
  end if;

  if new.status = 'done_verified' and old.status is distinct from 'done_verified' then
    if old.status <> 'done_reported' or not leader
       or auth.uid() = old.reported_by then
      raise exception 'verification requires leader and a different reporter';
    end if;
    new.verified_by := auth.uid();
    new.verified_at := now();
  elsif new.status = 'done_reported'
        and old.status is distinct from 'done_reported' then
    if not leader and auth.uid() not in (old.assignee_id, old.created_by) then
      raise exception 'only assignee, creator or leader can report done';
    end if;
    new.reported_by := auth.uid();
    new.reported_at := now();
    new.verified_by := null;
    new.verified_at := null;
  else
    new.reported_by := old.reported_by;
    new.reported_at := old.reported_at;
    new.verified_by := old.verified_by;
    new.verified_at := old.verified_at;
  end if;
  new.updated_at := now();
  return new;
end;
$$;

create or replace function public.sanadak_guard_work_update()
returns trigger
language plpgsql security definer set search_path = public
as $$
declare item public.work_items%rowtype;
begin
  if auth.uid() is not null then new.author_id := auth.uid(); end if;
  if coalesce(new.file_url, '') <> ''
     and new.file_url !~ '^https://[^/@[:space:]]+(/[^[:space:]]*)?$' then
    raise exception 'file_url must be a direct https URL';
  end if;
  select * into item from public.work_items where id = new.item_id;
  if not found then raise exception 'work item not found'; end if;
  if new.kind = 'verification' and (
    not public.sanadak_is_owner_or_leader()
    or auth.uid() = item.reported_by
    or item.status <> 'done_verified'
  ) then
    raise exception 'invalid verification update';
  end if;
  if new.kind = 'done_report' and item.status <> 'done_reported' then
    raise exception 'invalid done report update';
  end if;
  return new;
end;
$$;

create or replace function public.sanadak_guard_work_step()
returns trigger
language plpgsql security definer set search_path = public
as $$
declare item public.work_items%rowtype;
begin
  if tg_op = 'INSERT' then
    return new;
  end if;
  new.id := old.id;
  new.item_id := old.item_id;
  new.created_at := old.created_at;
  select * into item from public.work_items where id = old.item_id;
  if auth.uid() is not null
     and new.title is distinct from old.title
     and not public.sanadak_is_owner_or_leader()
     and auth.uid() <> item.created_by
     and coalesce((
       select ap.plan_change from public.assistant_permissions ap
       where ap.user_id = auth.uid()
     ), 'ask') <> 'allow' then
    raise exception 'only planner, creator or leader can retitle a step';
  end if;
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists sanadak_guard_work_item on public.work_items;
create trigger sanadak_guard_work_item
before insert or update on public.work_items
for each row execute function public.sanadak_guard_work_item();
drop trigger if exists sanadak_guard_work_update on public.work_updates;
create trigger sanadak_guard_work_update
before insert on public.work_updates
for each row execute function public.sanadak_guard_work_update();
drop trigger if exists sanadak_guard_work_step on public.work_steps;
create trigger sanadak_guard_work_step
before insert or update on public.work_steps
for each row execute function public.sanadak_guard_work_step();

drop policy if exists "delete work steps" on public.work_steps;
create policy "delete work steps" on public.work_steps
  for delete to authenticated
  using (
    exists (select 1 from public.work_items w
            where w.id = item_id and public.can_see_work_item(w))
    and (public.room_is_leader() or coalesce((
      select ap.plan_change from public.assistant_permissions ap
      where ap.user_id = auth.uid()
    ), 'ask') = 'allow')
  );

-- Invalidate invites issued under the old reusable-link contract.
update public.room_invites
set revoked_at = now()
where used_at is null and revoked_at is null;

-- Verification queries (read-only; run after the section above):
-- select count(*) from public.messages where room_id is null;
-- select slug, title from public.rooms order by slug;
-- select count(*) from public.room_members;
-- select policyname, cmd from pg_policies
--   where schemaname = 'public' and tablename = 'messages';


-- Least-privilege defaults for new assistants, preserving current active
-- participants' existing edit access explicitly instead of by fallback.
insert into public.assistant_permissions
  (user_id, access_level, scope, plan_change)
select user_id, 'edit', 'assigned', 'ask'
from public.room_participants
where not disabled and not is_owner and role <> 'leader'
on conflict (user_id) do nothing;
alter table public.assistant_permissions
  alter column access_level set default 'read';

create unique index if not exists room_participants_display_name_uidx
  on public.room_participants (lower(display_name));

-- Replace the legacy edit-by-default work policy with read-by-default.
drop policy if exists "edit work items" on public.work_items;
create policy "edit work items" on public.work_items
  for update to authenticated
  using (public.can_see_work_item(work_items)
    and (public.room_is_leader() or coalesce((
      select ap.access_level from public.assistant_permissions ap
      where ap.user_id = auth.uid()
    ), 'read') <> 'read'))
  with check (public.can_see_work_item(work_items));

-- Read-only participants cannot add work updates; verification updates
-- are already restricted by sanadak_guard_work_update above.
create or replace function public.sanadak_guard_work_update_access()
returns trigger
language plpgsql security definer set search_path = public
as $$
begin
  if auth.uid() is not null
     and not public.sanadak_is_owner_or_leader()
     and coalesce((
       select ap.access_level from public.assistant_permissions ap
       where ap.user_id = auth.uid()
     ), 'read') = 'read' then
    raise exception 'read-only participant cannot add work updates';
  end if;
  return new;
end;
$$;
drop trigger if exists sanadak_guard_work_update_access on public.work_updates;
create trigger sanadak_guard_work_update_access
before insert on public.work_updates
for each row execute function public.sanadak_guard_work_update_access();

-- A step cannot be self-verified by a non-leader.
create or replace function public.sanadak_guard_work_step_verify()
returns trigger
language plpgsql security definer set search_path = public
as $$
begin
  if new.status = 'done_verified'
     and old.status is distinct from 'done_verified'
     and auth.uid() is not null
     and not public.sanadak_is_owner_or_leader() then
    raise exception 'step verification requires owner or leader';
  end if;
  return new;
end;
$$;
drop trigger if exists sanadak_guard_work_step_verify on public.work_steps;
create trigger sanadak_guard_work_step_verify
before update on public.work_steps
for each row execute function public.sanadak_guard_work_step_verify();

-- Message flood guard: 60 messages per author per minute is far above
-- normal room use and stops a compromised account flooding everyone.
create or replace function public.sanadak_message_rate_guard()
returns trigger
language plpgsql security definer set search_path = public
as $$
begin
  if new.author_user_id is not null and (
    select count(*) from public.messages
    where author_user_id = new.author_user_id
      and created_at > now() - interval '1 minute'
  ) >= 60 then
    raise exception 'message rate limit';
  end if;
  return new;
end;
$$;
drop trigger if exists sanadak_message_rate_guard on public.messages;
create trigger sanadak_message_rate_guard
before insert on public.messages
for each row execute function public.sanadak_message_rate_guard();
