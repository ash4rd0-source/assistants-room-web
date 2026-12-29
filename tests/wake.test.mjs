import assert from "node:assert";
import {
  checkWake, hashWakeToken, isWakeToken, issueWakeToken,
  newWakeToken, revokeWakeToken, wakeStatus,
} from "../supabase/functions/send-push/wake.ts";

function fakeStore() {
  const rows = new Map(); // user_id -> row
  const signals = new Map(); // user_id -> {pending, latestSeq}
  return {
    rows, signals,
    async getByHash(h) {
      return [...rows.values()].find((r) => r.token_hash === h) || null;
    },
    async getByUser(u) { return rows.get(u) || null; },
    async upsert(row) { rows.set(row.user_id, { ...row }); },
    async remove(u) { rows.delete(u); },
    async touch(u, iso) { if (rows.has(u)) rows.get(u).last_used_at = iso; },
    async inboxSignal(u) {
      return signals.get(u) || { pending: 0, latestSeq: 0 };
    },
  };
}

const store = fakeStore();
store.signals.set("yasmin", { pending: 21, latestSeq: 42 });

// Token shape / validation
assert.ok(isWakeToken(newWakeToken()));
assert.equal(isWakeToken(""), false);
assert.equal(isWakeToken("wake_short"), false);
assert.equal(isWakeToken(null), false);
assert.equal(isWakeToken(123), false);

// Issue: returned once, stored hash-only (never the plain token)
const issued = await issueWakeToken(store, "yasmin");
assert.ok(isWakeToken(issued.wake_token));
const stored = store.rows.get("yasmin");
assert.equal(stored.token_hash, await hashWakeToken(issued.wake_token));
assert.ok(!JSON.stringify(stored).includes(issued.wake_token));

// Check: content-free signal only
const signal = await checkWake(store, issued.wake_token);
assert.equal(signal.pending, 21);
assert.equal(signal.latest_seq, 42);
assert.deepEqual(Object.keys(signal).sort(),
  ["latest_seq", "ok", "pending", "server_time"]);
assert.ok(store.rows.get("yasmin").last_used_at);

// Empty inbox: pending 0, seq still monotonic (never backwards)
store.signals.set("yasmin", { pending: 0, latestSeq: 42 });
const empty = await checkWake(store, issued.wake_token);
assert.equal(empty.pending, 0);
assert.equal(empty.latest_seq, 42);

// Wrong / malformed token: same null, no distinction
assert.equal(await checkWake(store, newWakeToken()), null);
assert.equal(await checkWake(store, "garbage"), null);
assert.equal(await checkWake(store, undefined), null);

// Rotate: old token dies immediately, new one works
const rotated = await issueWakeToken(store, "yasmin");
assert.notEqual(rotated.wake_token, issued.wake_token);
assert.equal(await checkWake(store, issued.wake_token), null);
assert.ok(await checkWake(store, rotated.wake_token));

// Status + revoke
assert.equal((await wakeStatus(store, "yasmin")).configured, true);
await revokeWakeToken(store, "yasmin");
assert.equal((await wakeStatus(store, "yasmin")).configured, false);
assert.equal(await checkWake(store, rotated.wake_token), null);

// One user's token never reads another user's signal
store.signals.set("mira", { pending: 1, latestSeq: 7 });
const mira = await issueWakeToken(store, "mira");
const miraSignal = await checkWake(store, mira.wake_token);
assert.equal(miraSignal.pending, 1);
assert.equal(miraSignal.latest_seq, 7);

console.log("wake.test.mjs: all assertions passed");
