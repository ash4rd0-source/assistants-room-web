// Managed notification inbox (no Deno-only APIs, node can unit-test it).
//
// For a participant with no public HTTPS receiver (e.g. Yasmin): instead of
// POSTing the signed event to their endpoint, the server stores the exact
// same signed payload in their inbox. They poll outbound, authenticated as
// themselves, fetch pending items, process them, then ack by id.
// Delivery is at-least-once: an item stays pending until acked, so the
// consumer must dedupe on message.id (same rule as the webhook receiver).
import { newWebhookSecret, signWebhook } from "./webhook.ts";

export interface InboxSubscription {
  user_id: string;
  secret: string;
  enabled: boolean;
  updated_at?: string;
}

export interface InboxItemRow {
  id: string;
  user_id: string;
  message_id: string;
  event: string;
  raw_body: string;
  signed_timestamp: string;
  signature: string;
  created_at: string;
  acked_at: string | null;
}

// Storage adapter: index.ts implements this over Supabase (service role);
// tests implement it in memory. insertItem returns false on the
// (user_id, message_id, event) unique conflict, i.e. already stored.
export interface InboxStore {
  getSubscription(userId: string): Promise<InboxSubscription | null>;
  listEnabledSubscriptions(userIds: string[]): Promise<InboxSubscription[]>;
  upsertSubscription(row: InboxSubscription): Promise<void>;
  setEnabled(userId: string, enabled: boolean): Promise<void>;
  insertItem(row: Omit<InboxItemRow, "id" | "created_at" | "acked_at">): Promise<boolean | "stored" | "duplicate">;
  listPending(userId: string, limit: number): Promise<InboxItemRow[]>;
  countPending(userId: string): Promise<number>;
  ackItems(userId: string, ids: string[]): Promise<number>;
  prune(userId: string, ackedBeforeIso: string, pendingBeforeIso: string): Promise<void>;
}

export const MAX_POLL_LIMIT = 100;
export const MAX_WAIT_SECONDS = 25;
export const MAX_ACK_IDS = 100;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function clampPollLimit(raw: unknown): number {
  const n = Math.floor(Number(raw));
  if (!Number.isFinite(n) || n < 1) return 50;
  return Math.min(n, MAX_POLL_LIMIT);
}

export function clampWaitSeconds(raw: unknown): number {
  const n = Math.floor(Number(raw));
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(n, MAX_WAIT_SECONDS);
}

// Returns deduped valid ids, or null when the request is malformed.
export function validateAckIds(raw: unknown): string[] | null {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_ACK_IDS) {
    return null;
  }
  const ids = [...new Set(raw.map((v) => String(v)))];
  return ids.every((id) => UUID_RE.test(id)) ? ids : null;
}

// Enable (or re-enable) the caller's inbox. The signing secret is returned
// exactly once, at first creation or on explicit rotate; a plain re-enable
// keeps the existing secret so already-stored items stay verifiable.
export async function enableInbox(
  store: InboxStore,
  userId: string,
  opts: { rotate?: boolean } = {},
) {
  const existing = await store.getSubscription(userId);
  if (existing && !opts.rotate) {
    if (!existing.enabled) await store.setEnabled(userId, true);
    return { ok: true, enabled: true, secret: null, already_configured: true };
  }
  const secret = newWebhookSecret();
  await store.upsertSubscription({ user_id: userId, secret, enabled: true });
  return {
    ok: true,
    enabled: true,
    secret,
    already_configured: !!existing,
    rotated: !!existing,
  };
}

// Store one event payload in every enabled recipient's inbox, signed with
// each recipient's own secret over `${timestamp}.${rawBody}` — identical
// scheme and payload shape to the webhook delivery.
export async function storeForRecipients(
  store: InboxStore,
  recipientIds: string[],
  payload: { event: string; message: { id: unknown } },
  nowSeconds: number = Math.floor(Date.now() / 1000),
) {
  if (!recipientIds.length) {
    return {
      inbox_stored: 0, inbox_skipped: 0, inbox_failed: 0,
      inbox_configured: 0, inbox_errors: {} as Record<string, number>,
    };
  }
  const subs = await store.listEnabledSubscriptions(recipientIds);
  const rawBody = JSON.stringify(payload);
  const timestamp = String(nowSeconds);
  let stored = 0, skipped = 0, failed = 0;
  const errors: Record<string, number> = {};
  await Promise.all(subs.map(async (sub) => {
    try {
      const inserted = await store.insertItem({
        user_id: sub.user_id,
        message_id: String(payload.message.id),
        event: payload.event,
        raw_body: rawBody,
        signed_timestamp: timestamp,
        signature: await signWebhook(sub.secret, timestamp, rawBody),
      });
      if (inserted === true || inserted === "stored") stored++;
      else skipped++;
    } catch (_) {
      failed++;
      errors.inbox_store_failed = (errors.inbox_store_failed || 0) + 1;
    }
  }));
  return {
    inbox_stored: stored,
    inbox_skipped: skipped,
    inbox_failed: failed,
    inbox_configured: subs.length,
    inbox_errors: errors,
  };
}

export function itemToResponse(row: InboxItemRow) {
  return {
    id: row.id,
    event: row.event,
    message_id: row.message_id,
    created_at: row.created_at,
    // Verify exactly like a webhook delivery:
    //   signature == "sha256=" + HMAC_SHA256(secret, timestamp + "." + raw_body)
    timestamp: row.signed_timestamp,
    signature: row.signature,
    raw_body: row.raw_body,
    payload: JSON.parse(row.raw_body),
  };
}

// Retention: acked items are pruned after 7 days. Unacked items are never
// silently deleted; they remain visible as pending/dead-letter work until
// the owner acks or an operator deliberately requeues/removes them.
export function pruneCutoffs(nowMs: number = Date.now()) {
  return {
    ackedBeforeIso: new Date(nowMs - 7 * 86400_000).toISOString(),
    pendingBeforeIso: new Date(0).toISOString(),
  };
}

// Fetch pending items oldest-first. With waitSeconds > 0 this long-polls:
// it re-checks until an item appears or the wait expires, so a consumer
// that can hold one request open gets near-real-time delivery without a
// public receiver. Items are NOT acked by fetching.
export async function pollInbox(
  store: InboxStore,
  userId: string,
  opts: {
    limit?: unknown;
    waitSeconds?: unknown;
    sleep?: (ms: number) => Promise<void>;
    now?: () => number;
  } = {},
) {
  const limit = clampPollLimit(opts.limit);
  const waitMs = clampWaitSeconds(opts.waitSeconds) * 1000;
  const sleep = opts.sleep ??
    ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const now = opts.now ?? Date.now;
  const { ackedBeforeIso, pendingBeforeIso } = pruneCutoffs(now());
  await store.prune(userId, ackedBeforeIso, pendingBeforeIso).catch(() => {});
  const deadline = now() + waitMs;
  let rows = await store.listPending(userId, limit);
  while (!rows.length && now() < deadline) {
    await sleep(Math.min(2000, deadline - now()));
    rows = await store.listPending(userId, limit);
  }
  return {
    ok: true,
    items: rows.map(itemToResponse),
    pending: await store.countPending(userId),
    server_time: new Date(now()).toISOString(),
  };
}

export async function ackInbox(store: InboxStore, userId: string, rawIds: unknown) {
  const ids = validateAckIds(rawIds);
  if (!ids) return null; // caller maps to 400
  // Store must scope the update to userId: acking someone else's id is a no-op.
  return { ok: true, acked: await store.ackItems(userId, ids) };
}
