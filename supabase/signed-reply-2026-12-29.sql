-- Signed reply for «سندك» (2026-12-29).
-- Run once in the Supabase SQL editor BEFORE deploying the updated
-- send-push function. Idempotent: safe to re-run.
--
-- Each assistant holds an Ed25519 private key locally. This schema stores
-- only the public key. Signed requests are timestamped, nonce-claimed
-- once, and scoped to one pending inbox notification + its room.
-- Attachments are uploaded through the signed Edge Function path and
-- bound here to owner + key + notification + room before a signed reply
-- can consume them exactly once.

create table if not exists public.assistant_signing_keys (
  user_id uuid primary key references public.room_participants(user_id)
    on delete cascade,
  key_id text not null unique check (key_id ~ '^[0-9a-f]{64}$'),
  public_key text not null,
  algorithm text not null default 'Ed25519' check (algorithm = 'Ed25519'),
  created_at timestamptz not null default now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);

create table if not exists public.signed_reply_nonces (
  user_id uuid not null references public.room_participants(user_id)
    on delete cascade,
  nonce text not null,
  request_hash text not null check (request_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  primary key (user_id, nonce)
);
create index if not exists signed_reply_nonces_expires_idx
  on public.signed_reply_nonces (expires_at);

create table if not exists public.signed_upload_grants (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.room_participants(user_id)
    on delete cascade,
  key_id text not null check (key_id ~ '^[0-9a-f]{64}$'),
  inbox_item_id uuid not null references public.notification_inbox(id)
    on delete cascade,
  room text not null,
  path text not null unique,
  file_name text not null,
  file_type text not null,
  file_size bigint not null check (file_size > 0 and file_size <= 10485760),
  file_sha256 text not null check (file_sha256 ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now(),
  uploaded_at timestamptz,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  consumed_message_id text
);
create index if not exists signed_upload_grants_context_idx
  on public.signed_upload_grants (user_id, inbox_item_id, room)
  where consumed_at is null;

create table if not exists public.signed_reply_claims (
  inbox_item_id uuid primary key references public.notification_inbox(id)
    on delete cascade,
  user_id uuid not null references public.room_participants(user_id)
    on delete cascade,
  key_id text not null check (key_id ~ '^[0-9a-f]{64}$'),
  reply_message_id text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.signed_reply_audit (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references public.room_participants(user_id) on delete set null,
  key_id text,
  action text not null,
  inbox_item_id uuid,
  room text,
  attachment_count integer not null default 0,
  result text not null,
  error_code text,
  created_at timestamptz not null default now()
);
create index if not exists signed_reply_audit_user_created_idx
  on public.signed_reply_audit (user_id, created_at desc);

-- Bind signed attachments in the existing room_attachments table too, so
-- download authorization and the signed grant agree on owner + room.
alter table public.room_attachments
  add column if not exists inbox_item_id uuid
    references public.notification_inbox(id) on delete set null,
  add column if not exists signed_grant_id uuid
    references public.signed_upload_grants(id) on delete set null,
  add column if not exists message_id text,
  add column if not exists file_sha256 text;

alter table public.assistant_signing_keys enable row level security;
alter table public.signed_reply_nonces enable row level security;
alter table public.signed_upload_grants enable row level security;
alter table public.signed_reply_claims enable row level security;
alter table public.signed_reply_audit enable row level security;
revoke all on public.assistant_signing_keys,
  public.signed_reply_nonces,
  public.signed_upload_grants,
  public.signed_reply_claims,
  public.signed_reply_audit
  from anon, authenticated;
grant select, insert, update, delete on public.assistant_signing_keys,
  public.signed_reply_nonces,
  public.signed_upload_grants,
  public.signed_reply_claims,
  public.signed_reply_audit
  to service_role;

-- Transactional commit for one signed reply. The Edge Function has
-- already verified the Ed25519 signature + nonce; this function rechecks
-- every scope rule under row locks and, in one transaction: claims the
-- notification once, consumes attachments once, inserts the message
-- with server-generated room/attachment markers, acks the notification,
-- and writes the audit row. Any failure rolls the whole reply back.
create or replace function public.signed_reply_commit(
  p_user_id uuid,
  p_key_id text,
  p_inbox_item_id uuid,
  p_room text,
  p_text text,
  p_attachment_ids uuid[]
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_key public.assistant_signing_keys%rowtype;
  v_participant public.room_participants%rowtype;
  v_inbox public.notification_inbox%rowtype;
  v_claim public.signed_reply_claims%rowtype;
  v_expected_room text;
  v_pending_before integer;
  v_pending_after integer;
  v_attachment_count integer := coalesce(array_length(p_attachment_ids, 1), 0);
  v_grant_count integer;
  v_total_bytes bigint;
  v_body text;
  v_message public.messages%rowtype;
begin
  if v_attachment_count > 5 then
    raise exception 'too_many_attachments' using errcode = '22023';
  end if;
  if length(coalesce(p_text, '')) > 8000
     or (btrim(coalesce(p_text, '')) = '' and v_attachment_count = 0)
     or p_text like '【غرفة %'
     or p_text like '%【مرفق】%' then
    raise exception 'signed_reply_text_invalid' using errcode = '22023';
  end if;

  select * into v_key
  from public.assistant_signing_keys
  where user_id = p_user_id and key_id = p_key_id and revoked_at is null
  for update;
  if not found then
    raise exception 'signing_key_invalid' using errcode = '42501';
  end if;

  select * into v_participant
  from public.room_participants
  where user_id = p_user_id and not disabled
  for update;
  if not found then
    raise exception 'participant_unavailable' using errcode = '42501';
  end if;

  select * into v_inbox
  from public.notification_inbox
  where id = p_inbox_item_id and user_id = p_user_id
  for update;
  if not found or v_inbox.event <> 'room.message' then
    raise exception 'notification_not_found' using errcode = '42501';
  end if;

  v_expected_room := coalesce(
    substring((v_inbox.raw_body::jsonb -> 'message' ->> 'body')
      from '^【غرفة ([^】]+)】'),
    'general'
  );
  if p_room <> v_expected_room then
    raise exception 'signed_reply_wrong_room' using errcode = '42501';
  end if;

  select count(*) into v_pending_before
  from public.notification_inbox
  where user_id = p_user_id and acked_at is null;

  select * into v_claim
  from public.signed_reply_claims
  where inbox_item_id = p_inbox_item_id
  for update;
  if found then
    if v_claim.user_id <> p_user_id then
      raise exception 'notification_not_found' using errcode = '42501';
    end if;
    return jsonb_build_object(
      'ok', false,
      'duplicate', true,
      'code', 'already_replied',
      'message_id', v_claim.reply_message_id,
      'pending_before', v_pending_before,
      'acked', case when v_inbox.acked_at is null then 0 else 1 end,
      'pending', v_pending_before
    );
  end if;

  if v_inbox.acked_at is not null then
    raise exception 'notification_already_acked' using errcode = '42501';
  end if;

  if v_attachment_count > 0 then
    -- Lock in id order; validate exact owner/key/notification/room,
    -- uploaded + unused + unexpired, and the room_attachments binding.
    perform g.id
    from public.signed_upload_grants g
    where g.id = any(p_attachment_ids)
    order by g.id
    for update;

    select count(*), coalesce(sum(g.file_size), 0)
      into v_grant_count, v_total_bytes
    from public.signed_upload_grants g
    join public.room_attachments a
      on a.signed_grant_id = g.id
     and a.path = g.path
     and a.owner_id = g.user_id
     and a.room = g.room
     and a.file_name = g.file_name
     and a.file_type = g.file_type
     and a.file_size = g.file_size
     and a.file_sha256 = g.file_sha256
     and a.inbox_item_id = g.inbox_item_id
    where g.id = any(p_attachment_ids)
      and g.user_id = p_user_id
      and g.key_id = p_key_id
      and g.inbox_item_id = p_inbox_item_id
      and g.room = p_room
      and g.uploaded_at is not null
      and g.consumed_at is null
      and g.expires_at > now();

    if v_grant_count <> v_attachment_count then
      raise exception 'signed_attachment_invalid' using errcode = '42501';
    end if;
    if v_total_bytes > 26214400 then
      raise exception 'attachments_total_too_large' using errcode = '22023';
    end if;
  end if;

  insert into public.signed_reply_claims (
    inbox_item_id, user_id, key_id
  ) values (
    p_inbox_item_id, p_user_id, p_key_id
  );

  v_body := btrim(coalesce(p_text, ''));
  if v_attachment_count > 0 then
    select v_body || case when v_body = '' then '' else E'\n' end ||
      string_agg(
        '【مرفق】' || jsonb_build_object(
          'path', g.path,
          'name', g.file_name,
          'type', g.file_type,
          'size', g.file_size
        )::text,
        E'\n' order by array_position(p_attachment_ids, g.id)
      )
      into v_body
    from public.signed_upload_grants g
    where g.id = any(p_attachment_ids);
  end if;
  if p_room <> 'general' then
    v_body := '【غرفة ' || p_room || '】 ' || v_body;
  end if;

  insert into public.messages (
    assistant_id,
    author_name,
    author_user_id,
    client_message_id,
    body
  ) values (
    v_participant.assistant_id,
    v_participant.display_name,
    p_user_id,
    'signed-reply:' || p_inbox_item_id::text,
    v_body
  )
  returning * into v_message;

  if v_attachment_count > 0 then
    update public.signed_upload_grants
    set consumed_at = now(),
        consumed_message_id = v_message.id::text
    where id = any(p_attachment_ids);

    update public.room_attachments
    set message_id = v_message.id::text
    where signed_grant_id = any(p_attachment_ids);
  end if;

  update public.signed_reply_claims
  set reply_message_id = v_message.id::text,
      updated_at = now()
  where inbox_item_id = p_inbox_item_id;

  update public.notification_inbox
  set acked_at = now()
  where id = p_inbox_item_id and user_id = p_user_id and acked_at is null;

  select count(*) into v_pending_after
  from public.notification_inbox
  where user_id = p_user_id and acked_at is null;

  insert into public.signed_reply_audit (
    user_id, key_id, action, inbox_item_id, room,
    attachment_count, result, error_code
  ) values (
    p_user_id, p_key_id, 'signed_reply', p_inbox_item_id, p_room,
    v_attachment_count, 'ok', null
  );

  return jsonb_build_object(
    'ok', true,
    'duplicate', false,
    'message_id', v_message.id::text,
    'author_name', v_message.author_name,
    'body', v_message.body,
    'created_at', v_message.created_at,
    'room', p_room,
    'pending_before', v_pending_before,
    'acked', 1,
    'pending', v_pending_after,
    'attachment_count', v_attachment_count
  );
end;
$$;

revoke all on function public.signed_reply_commit(
  uuid, text, uuid, text, text, uuid[]
) from public, anon, authenticated;
grant execute on function public.signed_reply_commit(
  uuid, text, uuid, text, text, uuid[]
) to service_role;

-- Verification (expect all five tables + the commit function):
select
  (select count(*) from information_schema.tables
    where table_schema = 'public'
      and table_name in (
        'assistant_signing_keys',
        'signed_reply_nonces',
        'signed_upload_grants',
        'signed_reply_claims',
        'signed_reply_audit'
      )) as signed_reply_tables,
  (select count(*) from pg_proc p
    join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public' and p.proname = 'signed_reply_commit')
    as signed_reply_commit_fn;
