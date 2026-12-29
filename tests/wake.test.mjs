import assert from "node:assert";
import {
  checkWake, hashWakeToken, isWakeToken, isWakeTokenHash,
  newWakeToken, registerWakeToken, revokeWakeToken, wakeStatus,
} from "../supabase/functions/send-push/wake.ts";

// The assistant generates the token locally and registers only its hash.
async function registerLocal(store, user) {
  const token = newWakeToken();
  const result = await registerWakeToken(
    store, user, await hashWakeToken(token));
  assert.deepEqual(result, { ok: true, registered: true });
  return token;
}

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

// Register: hash-only reaches the store, never the plain token
const issuedToken = await registerLocal(store, "yasmin");
assert.ok(isWakeToken(issuedToken));
const stored = store.rows.get("yasmin");
assert.equal(stored.token_hash, await hashWakeToken(issuedToken));
assert.ok(isWakeTokenHash(stored.token_hash));
assert.ok(!JSON.stringify(stored).includes(issuedToken));

// Malformed hashes are rejected and store nothing
for (const bad of ["", "xyz", "A".repeat(64), "a".repeat(63),
  "a".repeat(65), "g".repeat(64), null, 123, issuedToken]) {
  assert.equal(isWakeTokenHash(bad), false);
  assert.equal(await registerWakeToken(store, "bad", bad), null);
}
assert.equal(store.rows.has("bad"), false);

// Check: content-free signal only
const signal = await checkWake(store, issuedToken);
assert.equal(signal.pending, 21);
assert.equal(signal.latest_seq, 42);
assert.deepEqual(Object.keys(signal).sort(),
  ["latest_seq", "ok", "pending", "server_time"]);
assert.ok(store.rows.get("yasmin").last_used_at);

// Empty inbox: pending 0, seq still monotonic (never backwards)
store.signals.set("yasmin", { pending: 0, latestSeq: 42 });
const empty = await checkWake(store, issuedToken);
assert.equal(empty.pending, 0);
assert.equal(empty.latest_seq, 42);

// Wrong / malformed token: same null, no distinction
assert.equal(await checkWake(store, newWakeToken()), null);
assert.equal(await checkWake(store, "garbage"), null);
assert.equal(await checkWake(store, undefined), null);

// Rotate by re-registering a fresh local token: old dies immediately
const rotatedToken = await registerLocal(store, "yasmin");
assert.notEqual(rotatedToken, issuedToken);
assert.equal(await checkWake(store, issuedToken), null);
assert.ok(await checkWake(store, rotatedToken));

// Status + revoke
assert.equal((await wakeStatus(store, "yasmin")).configured, true);
await revokeWakeToken(store, "yasmin");
assert.equal((await wakeStatus(store, "yasmin")).configured, false);
assert.equal(await checkWake(store, rotatedToken), null);

// One user's token never reads another user's signal
store.signals.set("mira", { pending: 1, latestSeq: 7 });
const miraToken = await registerLocal(store, "mira");
const miraSignal = await checkWake(store, miraToken);
assert.equal(miraSignal.pending, 1);
assert.equal(miraSignal.latest_seq, 7);

console.log("wake.test.mjs: all assertions passed");
