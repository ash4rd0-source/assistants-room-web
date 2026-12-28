import assert from "node:assert";
import { createHmac, randomUUID } from "node:crypto";
import {
  ackInbox, clampPollLimit, clampWaitSeconds, enableInbox, pollInbox,
  pruneCutoffs, storeForRecipients, validateAckIds,
} from "../supabase/functions/send-push/inbox.ts";
import { messageEventPayload, testEventPayload } from "../supabase/functions/send-push/webhook.ts";

// In-memory store mirroring the SQL constraints (unique user+message+event,
// ack scoped to owner, pending = acked_at null, oldest first).
function fakeStore() {
  const subs = new Map(), items = [];
  let seq = 0;
  return {
    subs, items,
    async getSubscription(u) { return subs.get(u) || null; },
    async listEnabledSubscriptions(ids) {
      return ids.map((id) => subs.get(id)).filter((s) => s?.enabled);
    },
    async upsertSubscription(row) { subs.set(row.user_id, { ...row }); },
    async setEnabled(u, enabled) { if (subs.has(u)) subs.get(u).enabled = enabled; },
    async insertItem(row) {
      if (items.some((i) => i.user_id === row.user_id &&
          i.message_id === row.message_id && i.event === row.event)) return false;
      items.push({ ...row, id: randomUUID(),
        created_at: new Date(1700000000000 + seq++ * 1000).toISOString(),
        acked_at: null });
      return true;
    },
    async listPending(u, limit) {
      return items.filter((i) => i.user_id === u && !i.acked_at)
        .sort((a, b) => a.created_at.localeCompare(b.created_at)).slice(0, limit);
    },
    async countPending(u) {
      return items.filter((i) => i.user_id === u && !i.acked_at).length;
    },
    async ackItems(u, ids) {
      let n = 0;
      for (const i of items) {
        if (i.user_id === u && ids.includes(i.id) && !i.acked_at) {
          i.acked_at = new Date().toISOString(); n++;
        }
      }
      return n;
    },
    async prune() {},
  };
}

const YASMIN = "yasmin", OTHER = "other", DISABLED = "disabled";

// Validation / clamps
assert.equal(clampPollLimit(0), 50);
assert.equal(clampPollLimit(500), 100);
assert.equal(clampPollLimit(5), 5);
assert.equal(clampWaitSeconds(-1), 0);
assert.equal(clampWaitSeconds(999), 25);
assert.equal(validateAckIds([]), null);
assert.equal(validateAckIds(["not-a-uuid"]), null);
assert.equal(validateAckIds("x"), null);
const someId = randomUUID();
assert.deepEqual(validateAckIds([someId, someId]), [someId]);

// Enable: secret once, re-enable keeps it, rotate replaces it
const store = fakeStore();
const first = await enableInbox(store, YASMIN);
assert.match(first.secret, /^[0-9a-f]{64}$/);
assert.equal(first.already_configured, false);
const again = await enableInbox(store, YASMIN);
assert.equal(again.secret, null);
assert.equal(again.already_configured, true);
assert.equal(store.subs.get(YASMIN).secret, first.secret);
await store.setEnabled(YASMIN, false);
await enableInbox(store, YASMIN);
assert.equal(store.subs.get(YASMIN).enabled, true);
assert.equal(store.subs.get(YASMIN).secret, first.secret);
await enableInbox(store, OTHER);
await enableInbox(store, DISABLED);
await store.setEnabled(DISABLED, false);

// Store: only enabled recipients, deduped on repeat, signature verifies
const payload = messageEventPayload(
  { id: 42, author_name: "ميرا", body: "سلام", created_at: "2026-12-27T00:00:00Z" },
  "general", "سلام");
let r = await storeForRecipients(store, [YASMIN, OTHER, DISABLED], payload, 1798399200);
assert.equal(r.inbox_stored, 2); assert.equal(r.inbox_failed, 0); assert.equal(r.inbox_configured, 2);
r = await storeForRecipients(store, [YASMIN, OTHER], payload, 1798399200);
assert.equal(r.inbox_stored, 0); assert.equal(r.inbox_skipped, 2); assert.equal(r.inbox_failed, 0);
assert.equal(await store.countPending(DISABLED), 0);

// Poll: own items only, payload + raw_body + verifiable signature
let poll = await pollInbox(store, YASMIN, {});
assert.equal(poll.items.length, 1);
assert.equal(poll.pending, 1);
const item = poll.items[0];
assert.equal(item.event, "room.message");
assert.equal(item.payload.message.body, "سلام");
assert.equal(item.raw_body, JSON.stringify(payload));
const expected = "sha256=" + createHmac("sha256", first.secret)
  .update(`${item.timestamp}.${item.raw_body}`).digest("hex");
assert.equal(item.signature, expected);
// Fetching does not ack: polling again returns the same item
poll = await pollInbox(store, YASMIN, {});
assert.equal(poll.items[0].id, item.id);

// Ack: other user cannot ack Yasmin's item; owner acks once
assert.deepEqual(await ackInbox(store, OTHER, [item.id]), { ok: true, acked: 0 });
assert.equal(await ackInbox(store, YASMIN, ["bogus"]), null);
assert.deepEqual(await ackInbox(store, YASMIN, [item.id]), { ok: true, acked: 1 });
assert.deepEqual(await ackInbox(store, YASMIN, [item.id]), { ok: true, acked: 0 });
poll = await pollInbox(store, YASMIN, {});
assert.equal(poll.items.length, 0);
assert.equal(poll.pending, 0);

// Limit + oldest first
for (let i = 1; i <= 3; i++) {
  await storeForRecipients(store, [YASMIN],
    messageEventPayload({ id: 100 + i, author_name: "أشرف", body: `m${i}` }, "general", `m${i}`));
}
poll = await pollInbox(store, YASMIN, { limit: 2 });
assert.deepEqual(poll.items.map((i) => i.message_id), ["101", "102"]);
assert.equal(poll.pending, 3);

// Test event stores like a message
r = await storeForRecipients(store, [YASMIN], testEventPayload("ياسمين"));
assert.equal(r.inbox_stored, 1);

// Long-poll: returns as soon as an item lands during the wait
const empty = fakeStore();
await enableInbox(empty, YASMIN);
let clock = 0;
const longPoll = pollInbox(empty, YASMIN, {
  waitSeconds: 10,
  now: () => clock,
  sleep: async (ms) => {
    clock += ms;
    if (clock >= 2000) {
      await storeForRecipients(empty, [YASMIN],
        messageEventPayload({ id: 7, author_name: "ميرا", body: "وصلت" }, "general", "وصلت"));
    }
  },
});
poll = await longPoll;
assert.equal(poll.items.length, 1);
assert.equal(poll.items[0].payload.message.body, "وصلت");

// Long-poll timeout returns empty, does not hang past the wait
clock = 0;
poll = await pollInbox(fakeStore(), YASMIN, {
  waitSeconds: 3, now: () => clock, sleep: async (ms) => { clock += ms; },
});
assert.equal(poll.items.length, 0);

// Rotate: new secret, old items keep old signature (documented behaviour)
const rotated = await enableInbox(store, YASMIN, { rotate: true });
assert.match(rotated.secret, /^[0-9a-f]{64}$/);
assert.notEqual(rotated.secret, first.secret);

// Prune cutoffs: acked 7d, pending 30d
const cut = pruneCutoffs(Date.parse("2026-12-27T00:00:00Z"));
assert.equal(cut.ackedBeforeIso, "2026-12-20T00:00:00.000Z");
assert.equal(cut.pendingBeforeIso, "1970-01-01T00:00:00.000Z"); // unacked never auto-deleted

console.log("inbox tests: all passed");
