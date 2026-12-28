import assert from "node:assert";
import fs from "node:fs";

const read = (path) => fs.readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const schema = read("supabase/schema.sql");
const app = read("app.js");
const index = read("index.html");
const roomAdmin = read("supabase/functions/room-admin/index.ts");
const sendPush = read("supabase/functions/send-push/index.ts");

// Database contract: real rooms, forced identity, strict message RLS,
// idempotency, attachment binding and outbox claim.
for (const needle of [
  "client_message_id text",
  "messages_client_message_id_uidx",
  "sanadak_guard_message",
  "members read messages",
  "members insert messages",
  "room_attachments",
  "notification_outbox",
  "claim_notification_outbox",
  "for update skip locked",
  "revoke all on public.messages, public.room_participants, public.assistants",
  "delete work steps",
]) assert(schema.includes(needle), `schema missing ${needle}`);
assert(schema.includes("room_id is null and exists"), "unknown private stays owner-only");

// Invite contract: one-time, one hour, no password reset/session return.
assert(roomAdmin.includes("60 * 60_000"));
assert(roomAdmin.includes("used_at: claimedAt"));
assert(!roomAdmin.includes("updateUserById"));
assert(!roomAdmin.includes("signInWithPassword"));

// Client contract: CSP, grouping, drafts, no auto-ack, safe file links.
assert(index.includes("Content-Security-Policy"));
assert(index.includes("roomSubtitle"));
assert(app.includes("grouped"));
assert(app.includes("sanadak-draft:"));
assert(app.includes("client_message_id: clientMessageId"));
assert(!app.includes("inboxAutoLoop"));
assert(app.includes('parsed.protocol !== "https:"'));
assert(sendPush.includes("room_attachments"));
assert(sendPush.includes("safePreview"));

console.log("hardening tests: all passed");
