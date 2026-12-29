// send-push single-file bundle for Supabase dashboard deploy (2026-12-29).
// Bundled from functions/send-push/*.ts + functions/_shared/security.ts.
// Includes wake_check + wake_poll + wake_ack (wake token cannot post),
// Ed25519 signed_ping + signed_upload + signed_reply with attachments,
// and public-key-only signed_key_register/status/revoke.
// Deploy with verify_jwt=false (function authenticates itself).
// Run supabase/signed-reply-2026-12-29.sql before deploying this file.

// supabase/functions/send-push/index.ts
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import webpush from "npm:web-push@3.6.7";

// supabase/functions/_shared/security.ts
var ROOM_ORIGIN = "https://ash4rd0-source.github.io";
var ROOM_BASE = `${ROOM_ORIGIN}/assistants-room-web/`;
var ALLOWED_ORIGINS = new Set([
  ROOM_ORIGIN,
  "http://localhost:8000",
  "http://127.0.0.1:8000"
]);
function corsHeaders(req) {
  const origin = req.headers.get("origin") || "";
  const allowed = ALLOWED_ORIGINS.has(origin) ? origin : ROOM_ORIGIN;
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-webhook-secret, x-signed-action, x-signed-key-id, x-signed-timestamp, x-signed-nonce, x-signed-signature, x-signed-inbox-item-id, x-signed-room-b64, x-signed-file-name-b64, x-signed-file-type, x-signed-file-size, x-signed-file-sha256",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    Vary: "Origin"
  };
}
function parseIpv4(host) {
  const h = host.replace(/\.$/, "").toLowerCase();
  if (/^(0x[0-9a-f]+|\d+)$/.test(h) && !h.includes("."))
    return [0, 0, 0, 0];
  const parts = h.split(".");
  if (parts.length !== 4)
    return null;
  const nums = parts.map((p) => {
    if (/^0x[0-9a-f]+$/.test(p))
      return parseInt(p, 16);
    if (/^0[0-7]+$/.test(p) && p.length > 1)
      return parseInt(p, 8);
    if (!/^\d+$/.test(p))
      return NaN;
    return Number(p);
  });
  return nums.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) ? nums : [0, 0, 0, 0];
}
function isPrivateHost(rawHost) {
  const host = String(rawHost || "").replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (!host)
    return true;
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home") || host.endsWith(".lan"))
    return true;
  const ipv4 = parseIpv4(host);
  if (ipv4) {
    const [a, b] = ipv4;
    return a === 0 || a === 10 || a === 127 || a === 172 && b >= 16 && b <= 31 || a === 192 && b === 168 || a === 169 && b === 254 || a === 100 && b >= 64 && b <= 127 || a === 192 && b === 0 || a === 198 && (b === 18 || b === 19) || a >= 224;
  }
  if (host.includes(":")) {
    const h = host.split("%")[0];
    if (h === "::" || h === "::1")
      return true;
    if (/^fe[89ab][0-9a-f]:/.test(h) || /^f[cd]/.test(h) || /^ff/.test(h))
      return true;
    if (h.startsWith("2001:db8:"))
      return true;
    const mapped = h.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped)
      return isPrivateHost(mapped[1]);
    const mappedHex = h.match(/::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16), lo = parseInt(mappedHex[2], 16);
      return isPrivateHost(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
    }
    return false;
  }
  return false;
}
function validatePublicHttpsUrl(raw) {
  let u;
  try {
    u = new URL(String(raw || "").trim());
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username || u.password)
    return null;
  if (!u.hostname || isPrivateHost(u.hostname))
    return null;
  if (u.port && u.port !== "443")
    return null;
  return u.toString();
}
function createRateLimiter(opts) {
  const buckets = new Map;
  const maxKeys = opts.maxKeys || 5000;
  return {
    check(key, now = Date.now()) {
      const cleanKey = String(key || "unknown").slice(0, 200);
      const recent = (buckets.get(cleanKey) || []).filter((t) => now - t < opts.windowMs);
      if (recent.length >= opts.limit) {
        buckets.set(cleanKey, recent);
        return {
          allowed: false,
          retryAfterMs: Math.max(1, opts.windowMs - (now - recent[0]))
        };
      }
      recent.push(now);
      buckets.set(cleanKey, recent);
      if (buckets.size > maxKeys) {
        for (const [k, times] of buckets) {
          if (!times.some((t) => now - t < opts.windowMs))
            buckets.delete(k);
          if (buckets.size <= maxKeys)
            break;
        }
      }
      return { allowed: true, retryAfterMs: 0 };
    }
  };
}
function retryableHttpStatus(status) {
  return status === 408 || status === 425 || status === 429 || status >= 500;
}
function retryDelayMs(attempt) {
  return Math.min(30000, 500 * 2 ** Math.max(0, attempt - 1));
}
function isDuplicateError(error) {
  return error?.code === "23505" || /duplicate key|unique constraint/i.test(String(error?.message || ""));
}
function timingSafeEqual(a, b) {
  const left = new TextEncoder().encode(a || "");
  const right = new TextEncoder().encode(b || "");
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0;i < length; i++) {
    diff |= (left[i] || 0) ^ (right[i] || 0);
  }
  return diff === 0 && left.length > 0;
}
var PUSH_HOST_SUFFIXES = [
  "fcm.googleapis.com",
  "android.googleapis.com",
  ".push.services.mozilla.com",
  "web.push.apple.com",
  ".notify.windows.com"
];
function isKnownPushEndpoint(raw) {
  const url = validatePublicHttpsUrl(raw);
  if (!url)
    return false;
  const host = new URL(url).hostname.toLowerCase();
  return PUSH_HOST_SUFFIXES.some((suffix) => suffix.startsWith(".") ? host.endsWith(suffix) : host === suffix);
}

// supabase/functions/send-push/webhook.ts
function validateWebhookUrl(raw) {
  return validatePublicHttpsUrl(raw);
}
function newWebhookSecret() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function signWebhook(secret, timestamp, rawBody) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${timestamp}.${rawBody}`)));
  return "sha256=" + [...sig].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function messageEventPayload(message, room, cleanBody) {
  return {
    event: "room.message",
    message: {
      id: String(message.id),
      author_name: message.author_name || "",
      room,
      body: cleanBody,
      created_at: message.created_at || null
    },
    sent_at: new Date().toISOString()
  };
}
function testEventPayload(displayName) {
  return {
    event: "room.test",
    message: {
      id: `test-${Date.now()}`,
      author_name: "غرفة المساعدين",
      room: "general",
      body: `تنبيه تجريبي يا ${displayName} ✓`,
      created_at: new Date().toISOString()
    },
    sent_at: new Date().toISOString()
  };
}

// supabase/functions/send-push/inbox.ts
var MAX_POLL_LIMIT = 100;
var MAX_WAIT_SECONDS = 25;
var MAX_ACK_IDS = 100;
var UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function clampPollLimit(raw) {
  const n = Math.floor(Number(raw));
  if (!Number.isFinite(n) || n < 1)
    return 50;
  return Math.min(n, MAX_POLL_LIMIT);
}
function clampWaitSeconds(raw) {
  const n = Math.floor(Number(raw));
  if (!Number.isFinite(n) || n < 0)
    return 0;
  return Math.min(n, MAX_WAIT_SECONDS);
}
function validateAckIds(raw) {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_ACK_IDS) {
    return null;
  }
  const ids = [...new Set(raw.map((v) => String(v)))];
  return ids.every((id) => UUID_RE.test(id)) ? ids : null;
}
async function enableInbox(store, userId, opts = {}) {
  const existing = await store.getSubscription(userId);
  if (existing && !opts.rotate) {
    if (!existing.enabled)
      await store.setEnabled(userId, true);
    return { ok: true, enabled: true, secret: null, already_configured: true };
  }
  const secret = newWebhookSecret();
  await store.upsertSubscription({ user_id: userId, secret, enabled: true });
  return {
    ok: true,
    enabled: true,
    secret,
    already_configured: !!existing,
    rotated: !!existing
  };
}
async function storeForRecipients(store, recipientIds, payload, nowSeconds = Math.floor(Date.now() / 1000)) {
  if (!recipientIds.length) {
    return {
      inbox_stored: 0,
      inbox_skipped: 0,
      inbox_failed: 0,
      inbox_configured: 0,
      inbox_errors: {}
    };
  }
  const subs = await store.listEnabledSubscriptions(recipientIds);
  const rawBody = JSON.stringify(payload);
  const timestamp = String(nowSeconds);
  let stored = 0, skipped = 0, failed = 0;
  const errors = {};
  await Promise.all(subs.map(async (sub) => {
    try {
      const inserted = await store.insertItem({
        user_id: sub.user_id,
        message_id: String(payload.message.id),
        event: payload.event,
        raw_body: rawBody,
        signed_timestamp: timestamp,
        signature: await signWebhook(sub.secret, timestamp, rawBody)
      });
      if (inserted === true || inserted === "stored")
        stored++;
      else
        skipped++;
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
    inbox_errors: errors
  };
}
function itemToResponse(row) {
  return {
    id: row.id,
    event: row.event,
    message_id: row.message_id,
    created_at: row.created_at,
    timestamp: row.signed_timestamp,
    signature: row.signature,
    raw_body: row.raw_body,
    payload: JSON.parse(row.raw_body)
  };
}
function pruneCutoffs(nowMs = Date.now()) {
  return {
    ackedBeforeIso: new Date(nowMs - 7 * 86400000).toISOString(),
    pendingBeforeIso: new Date(0).toISOString()
  };
}
async function pollInbox(store, userId, opts = {}) {
  const limit = clampPollLimit(opts.limit);
  const waitMs = clampWaitSeconds(opts.waitSeconds) * 1000;
  const sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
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
    server_time: new Date(now()).toISOString()
  };
}
async function ackInbox(store, userId, rawIds) {
  const ids = validateAckIds(rawIds);
  if (!ids)
    return null;
  return { ok: true, acked: await store.ackItems(userId, ids) };
}

// supabase/functions/send-push/wake.ts
var TOKEN_RE = /^wake_[A-Za-z0-9_-]{32,128}$/;
function isWakeToken(raw) {
  return typeof raw === "string" && TOKEN_RE.test(raw);
}
async function hashWakeToken(token) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
var HASH_RE = /^[0-9a-f]{64}$/;
function isWakeTokenHash(raw) {
  return typeof raw === "string" && HASH_RE.test(raw);
}
async function registerWakeToken(store, userId, rawHash) {
  if (!isWakeTokenHash(rawHash))
    return null;
  await store.upsert({
    user_id: userId,
    token_hash: rawHash,
    created_at: new Date().toISOString(),
    last_used_at: null
  });
  return { ok: true, registered: true };
}
async function revokeWakeToken(store, userId) {
  await store.remove(userId);
  return { ok: true, revoked: true };
}
async function wakeStatus(store, userId) {
  const row = await store.getByUser(userId);
  return {
    ok: true,
    configured: !!row,
    created_at: row?.created_at || null,
    last_used_at: row?.last_used_at || null
  };
}
async function resolveWakeUser(store, rawToken, now = Date.now) {
  if (!isWakeToken(rawToken))
    return null;
  const row = await store.getByHash(await hashWakeToken(rawToken));
  if (!row)
    return null;
  await store.touch(row.user_id, new Date(now()).toISOString()).catch(() => {});
  return row.user_id;
}
async function checkWake(store, rawToken, now = Date.now) {
  const userId = await resolveWakeUser(store, rawToken, now);
  if (!userId)
    return null;
  const signal = await store.inboxSignal(userId);
  return {
    ok: true,
    pending: signal.pending,
    latest_seq: signal.latestSeq,
    server_time: new Date(now()).toISOString()
  };
}

// supabase/functions/send-push/signed-reply.ts
var SIGNED_ALGORITHM = "Ed25519";
var SIGNED_TIMESTAMP_SKEW_SECONDS = 300;
var MAX_SIGNED_REPLY_CHARS = 8000;
var MAX_SIGNED_ATTACHMENTS = 5;
var MAX_SIGNED_ATTACHMENT_BYTES = 10 * 1024 * 1024;
var MAX_SIGNED_ATTACHMENTS_TOTAL_BYTES = 25 * 1024 * 1024;
var SIGNED_UPLOAD_TTL_MS = 15 * 60 * 1000;
var UUID_RE2 = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
var KEY_ID_RE = /^[0-9a-f]{64}$/;
var NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
var SHA256_RE = /^[0-9a-f]{64}$/;
function bytesToBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes)
    binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
function base64UrlToBytes(raw) {
  if (typeof raw !== "string" || !/^[A-Za-z0-9_-]+$/.test(raw))
    return null;
  const padded = raw.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - raw.length % 4) % 4);
  try {
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return bytesToBase64Url(bytes) === raw ? bytes : null;
  } catch (_) {
    return null;
  }
}
async function sha256Hex(data) {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function stableStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map(stableStringify).join(",")}]`;
  }
  const entries = Object.entries(value).filter(([, v]) => v !== undefined).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(",")}}`;
}
async function keyIdFromPublicKey(publicKeyBytes) {
  return sha256Hex(publicKeyBytes);
}
async function canonicalSignedRequest(action, keyId, timestamp, nonce, payload) {
  return [
    "sanadak-signed-v1",
    action,
    keyId,
    String(timestamp),
    nonce,
    await sha256Hex(stableStringify(payload))
  ].join(`
`);
}
async function importPublicKey(publicKeyBytes) {
  return crypto.subtle.importKey("raw", publicKeyBytes, { name: SIGNED_ALGORITHM }, false, ["verify"]);
}
async function verifyEd25519(publicKeyBytes, signatureBytes, message) {
  if (publicKeyBytes.length !== 32 || signatureBytes.length !== 64) {
    return false;
  }
  try {
    const key = await importPublicKey(publicKeyBytes);
    return await crypto.subtle.verify({ name: SIGNED_ALGORITHM }, key, signatureBytes, new TextEncoder().encode(message));
  } catch (_) {
    return false;
  }
}
function signedError(status, code, error) {
  return { ok: false, status, code, error };
}
async function verifySignedRequest(store, raw, expectedAction, nowMs = Date.now()) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return signedError(400, "signed_request_invalid", "طلب موقّع غير صالح");
  }
  const body = raw;
  const action = body.action;
  const keyId = body.key_id;
  const timestamp = body.timestamp;
  const nonce = body.nonce;
  const signature = base64UrlToBytes(body.signature);
  const payload = body.payload;
  if (action !== expectedAction || typeof keyId !== "string" || !KEY_ID_RE.test(keyId) || typeof timestamp !== "number" || !Number.isInteger(timestamp) || typeof nonce !== "string" || !NONCE_RE.test(nonce) || !signature || signature.length !== 64 || !payload || typeof payload !== "object" || Array.isArray(payload)) {
    return signedError(400, "signed_request_invalid", "طلب موقّع غير صالح");
  }
  const nowSeconds = Math.floor(nowMs / 1000);
  if (Math.abs(nowSeconds - timestamp) > SIGNED_TIMESTAMP_SKEW_SECONDS) {
    return signedError(401, "signed_request_stale", "الطلب الموقّع قديم أو وقته غلط");
  }
  const row = await store.getByKeyId(keyId);
  if (!row || row.revoked_at || row.algorithm !== SIGNED_ALGORITHM) {
    return signedError(401, "signing_key_invalid", "مفتاح التوقيع غير صالح");
  }
  const publicKeyBytes = base64UrlToBytes(row.public_key);
  if (!publicKeyBytes || publicKeyBytes.length !== 32 || await keyIdFromPublicKey(publicKeyBytes) !== keyId) {
    return signedError(401, "signing_key_invalid", "مفتاح التوقيع غير صالح");
  }
  const canonical = await canonicalSignedRequest(expectedAction, keyId, timestamp, nonce, payload);
  if (!await verifyEd25519(publicKeyBytes, signature, canonical)) {
    return signedError(401, "signature_invalid", "التوقيع غير صالح");
  }
  const requestHash = await sha256Hex(canonical);
  const claimed = await store.claimNonce(row.user_id, nonce, requestHash, new Date(nowMs + (SIGNED_TIMESTAMP_SKEW_SECONDS + 60) * 1000).toISOString());
  if (!claimed) {
    return signedError(409, "signed_request_replay", "الطلب ده اتبعت قبل كده");
  }
  await store.touch(row.user_id, keyId, new Date(nowMs).toISOString()).catch(() => {});
  return {
    ok: true,
    userId: row.user_id,
    keyId,
    requestHash,
    payload
  };
}
async function registerSigningKey(store, userId, raw, nowMs = Date.now()) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    return null;
  const body = raw;
  if (body.algorithm !== SIGNED_ALGORITHM)
    return null;
  const publicKeyBytes = base64UrlToBytes(body.public_key);
  const signature = base64UrlToBytes(body.signature);
  const timestamp = body.timestamp;
  const nonce = body.nonce;
  if (!publicKeyBytes || publicKeyBytes.length !== 32 || !signature || signature.length !== 64 || typeof timestamp !== "number" || !Number.isInteger(timestamp) || typeof nonce !== "string" || !NONCE_RE.test(nonce) || Math.abs(Math.floor(nowMs / 1000) - timestamp) > SIGNED_TIMESTAMP_SKEW_SECONDS) {
    return null;
  }
  const keyId = await keyIdFromPublicKey(publicKeyBytes);
  const payload = {
    algorithm: SIGNED_ALGORITHM,
    public_key: bytesToBase64Url(publicKeyBytes)
  };
  const canonical = await canonicalSignedRequest("signed_key_register", keyId, timestamp, nonce, payload);
  if (!await verifyEd25519(publicKeyBytes, signature, canonical))
    return null;
  await store.upsert({
    user_id: userId,
    key_id: keyId,
    public_key: payload.public_key,
    algorithm: SIGNED_ALGORITHM,
    created_at: new Date(nowMs).toISOString(),
    last_used_at: null,
    revoked_at: null
  });
  await store.audit({
    user_id: userId,
    key_id: keyId,
    action: "signed_key_register",
    inbox_item_id: null,
    room: null,
    attachment_count: 0,
    result: "ok",
    error_code: null
  }).catch(() => {});
  return { ok: true, registered: true, key_id: keyId };
}
async function revokeSigningKey(store, userId) {
  const existing = await store.getByUser(userId);
  await store.remove(userId);
  await store.audit({
    user_id: userId,
    key_id: existing?.key_id || null,
    action: "signed_key_revoke",
    inbox_item_id: null,
    room: null,
    attachment_count: 0,
    result: "ok",
    error_code: null
  }).catch(() => {});
  return { ok: true, revoked: true };
}
async function signingKeyStatus(store, userId) {
  const row = await store.getByUser(userId);
  return {
    ok: true,
    configured: !!row && !row.revoked_at,
    key_id: row && !row.revoked_at ? row.key_id : null,
    algorithm: row && !row.revoked_at ? row.algorithm : null,
    created_at: row?.created_at || null,
    last_used_at: row?.last_used_at || null
  };
}
function notificationRoom(rawBody) {
  try {
    const payload = typeof rawBody === "string" ? JSON.parse(rawBody) : rawBody;
    const message = payload?.message;
    if (!message || typeof message.body !== "string" || !message.id) {
      return null;
    }
    return message.body.match(/^【غرفة ([^】]+)】\s*/)?.[1] ?? "general";
  } catch (_) {
    return null;
  }
}
function isUuid(raw) {
  return typeof raw === "string" && UUID_RE2.test(raw);
}
function prepareSignedReply(expectedRoom, rawText, rawRoom, attachmentCount) {
  if (typeof rawText !== "string" && rawText !== undefined && rawText !== null) {
    return null;
  }
  const text = typeof rawText === "string" ? rawText.trim() : "";
  if (text.length > MAX_SIGNED_REPLY_CHARS)
    return null;
  if (!text && attachmentCount === 0)
    return null;
  if (text.startsWith("【غرفة "))
    return null;
  if (text.split(`
`).some((line) => line.startsWith("【مرفق】"))) {
    return null;
  }
  const room = rawRoom === undefined || rawRoom === null || rawRoom === "" ? expectedRoom : String(rawRoom).trim();
  if (room !== expectedRoom)
    return null;
  return { room, text };
}
var ALLOWED_SIGNED_ATTACHMENT_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "application/pdf",
  "text/plain",
  "text/csv",
  "text/markdown",
  "application/zip",
  "application/msword",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.ms-excel",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.ms-powerpoint",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  "audio/mpeg",
  "audio/ogg",
  "audio/wav",
  "audio/x-wav",
  "video/mp4",
  "video/webm"
]);
function validateSignedAttachmentMeta(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw))
    return null;
  const meta = raw;
  const name = typeof meta.name === "string" ? meta.name.split(/[\\/]/).pop().trim() : "";
  const type = typeof meta.type === "string" ? meta.type.trim().toLowerCase() : "";
  const size = meta.size;
  const sha256 = meta.sha256;
  if (!name || name.length > 180 || /[\u0000-\u001f\u007f]/.test(name) || !ALLOWED_SIGNED_ATTACHMENT_TYPES.has(type) || typeof size !== "number" || !Number.isInteger(size) || size <= 0 || size > MAX_SIGNED_ATTACHMENT_BYTES || typeof sha256 !== "string" || !SHA256_RE.test(sha256)) {
    return null;
  }
  return { name, type, size, sha256 };
}
function startsWithBytes(bytes, prefix) {
  return prefix.every((b, i) => bytes[i] === b);
}
function asciiAt(bytes, offset, text) {
  return [...text].every((c, i) => bytes[offset + i] === c.charCodeAt(0));
}
function signedAttachmentBytesMatchType(type, bytes) {
  switch (type) {
    case "image/png":
      return startsWithBytes(bytes, [137, 80, 78, 71, 13, 10, 26, 10]);
    case "image/jpeg":
      return startsWithBytes(bytes, [255, 216, 255]);
    case "image/webp":
      return asciiAt(bytes, 0, "RIFF") && asciiAt(bytes, 8, "WEBP");
    case "image/gif":
      return asciiAt(bytes, 0, "GIF87a") || asciiAt(bytes, 0, "GIF89a");
    case "application/pdf":
      return asciiAt(bytes, 0, "%PDF-");
    case "application/zip":
    case "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
    case "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
    case "application/vnd.openxmlformats-officedocument.presentationml.presentation":
      return startsWithBytes(bytes, [80, 75, 3, 4]) || startsWithBytes(bytes, [80, 75, 5, 6]) || startsWithBytes(bytes, [80, 75, 7, 8]);
    case "application/msword":
    case "application/vnd.ms-excel":
    case "application/vnd.ms-powerpoint":
      return startsWithBytes(bytes, [208, 207, 17, 224, 161, 177, 26, 225]);
    case "audio/mpeg":
      return asciiAt(bytes, 0, "ID3") || bytes[0] === 255 && (bytes[1] & 224) === 224;
    case "audio/ogg":
      return asciiAt(bytes, 0, "OggS");
    case "audio/wav":
    case "audio/x-wav":
      return asciiAt(bytes, 0, "RIFF") && asciiAt(bytes, 8, "WAVE");
    case "video/mp4":
      return asciiAt(bytes, 4, "ftyp");
    case "video/webm":
      return startsWithBytes(bytes, [26, 69, 223, 163]);
    case "text/plain":
    case "text/csv":
    case "text/markdown": {
      if (bytes.includes(0))
        return false;
      try {
        new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        return true;
      } catch (_) {
        return false;
      }
    }
    default:
      return false;
  }
}
function validateSignedAttachmentGrants(grants, context) {
  if (grants.length > MAX_SIGNED_ATTACHMENTS) {
    return { ok: false, code: "too_many_attachments" };
  }
  const seen = new Set;
  let totalBytes = 0;
  const nowMs = context.nowMs ?? Date.now();
  for (const grant of grants) {
    if (seen.has(grant.id))
      return { ok: false, code: "duplicate_attachment" };
    seen.add(grant.id);
    if (grant.user_id !== context.userId) {
      return { ok: false, code: "attachment_other_owner" };
    }
    if (grant.key_id !== context.keyId) {
      return { ok: false, code: "attachment_other_key" };
    }
    if (grant.inbox_item_id !== context.inboxItemId) {
      return { ok: false, code: "attachment_other_notification" };
    }
    if (grant.room !== context.room) {
      return { ok: false, code: "attachment_wrong_room" };
    }
    if (!grant.uploaded_at) {
      return { ok: false, code: "attachment_not_uploaded" };
    }
    if (grant.consumed_at) {
      return { ok: false, code: "attachment_already_used" };
    }
    if (Date.parse(grant.expires_at) <= nowMs) {
      return { ok: false, code: "attachment_expired" };
    }
    if (!validateSignedAttachmentMeta({
      name: grant.file_name,
      type: grant.file_type,
      size: grant.file_size,
      sha256: grant.file_sha256
    })) {
      return { ok: false, code: "attachment_meta_invalid" };
    }
    totalBytes += grant.file_size;
    if (totalBytes > MAX_SIGNED_ATTACHMENTS_TOTAL_BYTES) {
      return { ok: false, code: "attachments_total_too_large" };
    }
  }
  return { ok: true, totalBytes };
}
function validateAttachmentIds(raw) {
  if (raw === undefined || raw === null)
    return [];
  if (!Array.isArray(raw) || raw.length > MAX_SIGNED_ATTACHMENTS)
    return null;
  const ids = raw.map((v) => String(v));
  if (!ids.every(isUuid))
    return null;
  return new Set(ids).size === ids.length ? ids : null;
}

// supabase/functions/send-push/delivery-core.ts
function shouldReleasePushClaim(opts) {
  if (opts.duplicateClaim)
    return false;
  return !opts.anySuccess || !!opts.webRetryable || !!opts.fcmRetryable;
}
function emptyChannel(extra = {}) {
  return {
    eligible: 0,
    configured: 0,
    attempted: 0,
    sent: 0,
    stored: 0,
    failed: 0,
    removed: 0,
    skipped_duplicate: 0,
    errors: {},
    ...extra
  };
}
function addError(channel, code) {
  const safe = String(code || "unknown_error").slice(0, 80);
  channel.errors[safe] = (channel.errors[safe] || 0) + 1;
}
function classifyAiBridgeResponse(status, body) {
  if (status === 404 || body?.code === "NOT_FOUND") {
    return { status: "failed", reason: "ai_bridge_not_deployed", http_status: status };
  }
  if (status === 401 || status === 403) {
    return { status: "failed", reason: "ai_bridge_unauthorized", http_status: status };
  }
  if (status < 200 || status >= 300) {
    return { status: "failed", reason: `ai_bridge_http_${status}`, http_status: status };
  }
  if (!body || typeof body !== "object") {
    return { status: "failed", reason: "ai_bridge_invalid_response", http_status: status };
  }
  return {
    status: "ok",
    ai_replies: Number(body.ai_replies || 0),
    results: Array.isArray(body.results) ? body.results.slice(0, 20).map((r) => ({
      name: String(r?.name || "").slice(0, 40),
      status: String(r?.status || r?.skipped || "").slice(0, 40)
    })) : []
  };
}
function notificationRetryable(channels) {
  return Object.values(channels).some((channel) => channel?.retryable === true || Object.keys(channel?.errors || {}).some((code) => /timeout|network|http_408|http_425|http_429|http_5\d\d|query_failed|store_failed/.test(code)));
}

// supabase/functions/send-push/index.ts
var json = (req, body, status = 200) => new Response(JSON.stringify(body), {
  status,
  headers: { ...corsHeaders(req), "Content-Type": "application/json" }
});
var actionLimiter = createRateLimiter({ limit: 240, windowMs: 60000 });
var notifyLimiter = createRateLimiter({ limit: 60, windowMs: 60000 });
var signedLimiter = createRateLimiter({ limit: 60, windowMs: 60000 });
var roomOf = (body = "") => body.match(/^【غرفة ([^】]+)】\s*/)?.[1] ?? "general";
var cleanBody = (body = "") => body.replace(/^【غرفة [^】]+】\s*/, "").split(`
`).map((line) => {
  if (!line.startsWith("【مرفق】"))
    return line;
  try {
    const meta = JSON.parse(line.slice("【مرفق】".length));
    return `${String(meta.type || "").startsWith("image/") ? "\uD83D\uDDBC" : "\uD83D\uDCCE"} ${String(meta.name || "مرفق").slice(0, 180)}`;
  } catch (_) {
    return "\uD83D\uDCCE مرفق";
  }
}).join(`
`).trim();
var ATTACH_BUCKET = "room-attachments";
var MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
var ATTACH_PATH_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[A-Za-z0-9._-]{1,120}$/i;
var safeAttachName = (name = "") => String(name).split(/[\\/]/).pop().trim().slice(0, 180) || "file";
var storageAttachName = (name = "") => safeAttachName(name).normalize("NFKD").replace(/[^\w.-]+/g, "-").replace(/-+/g, "-").replace(/^[.-]+|[.-]+$/g, "").slice(-100) || "file";
Deno.serve(async (req) => {
  if (req.method === "OPTIONS")
    return new Response("ok", { headers: corsHeaders(req) });
  const url = Deno.env.get("SUPABASE_URL");
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"));
  const isSignedUpload = req.headers.get("x-signed-action") === "signed_upload";
  const body = isSignedUpload ? {} : await req.json().catch(() => ({}));
  async function getPushConfig() {
    const { data: existing, error } = await admin.from("push_config").select("*").eq("id", 1).maybeSingle();
    if (error)
      throw new Error(`push_config: ${error.message}`);
    if (existing)
      return existing;
    const keys = webpush.generateVAPIDKeys();
    const row = {
      id: 1,
      vapid_public_key: keys.publicKey,
      vapid_private_key: keys.privateKey,
      webhook_secret: crypto.randomUUID() + crypto.randomUUID()
    };
    const { error: insertError } = await admin.from("push_config").insert(row);
    if (!insertError)
      return row;
    const { data: stored } = await admin.from("push_config").select("*").eq("id", 1).single();
    return stored;
  }
  let config;
  try {
    config = await getPushConfig();
  } catch (e) {
    return json(req, { error: e instanceof Error ? e.message : "push_config unavailable" }, 500);
  }
  webpush.setVapidDetails(Deno.env.get("VAPID_SUBJECT") || "mailto:ash4rd0@gmail.com", config.vapid_public_key, config.vapid_private_key);
  async function sendToSubscriptions(subs, payload) {
    const channel = emptyChannel({
      eligible: subs.length,
      configured: subs.length,
      attempted: subs.length
    });
    await Promise.all(subs.map(async (s) => {
      try {
        await webpush.sendNotification({ endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } }, JSON.stringify(payload), { TTL: 3600, urgency: "high" });
        channel.sent++;
      } catch (e) {
        const status = Number(e?.statusCode || 0);
        if (status === 404 || status === 410) {
          await admin.from("push_subscriptions").delete().eq("endpoint", s.endpoint);
          channel.removed++;
          addError(channel, `http_${status}_removed`);
        } else {
          channel.failed++;
          addError(channel, status ? `http_${status}` : "network_error");
          if (!status || retryableHttpStatus(status))
            channel.retryable = true;
        }
      }
    }));
    return { ...channel, sent: channel.sent, removed: channel.removed };
  }
  async function getFcmServiceAccount() {
    if (config.fcm_service_account)
      return config.fcm_service_account;
    try {
      const { data: file, error } = await admin.storage.from("private-config").download("fcm-service-account.json");
      if (error || !file)
        return null;
      const sa = JSON.parse(await file.text());
      await admin.from("push_config").update({ fcm_service_account: sa }).eq("id", 1);
      await admin.storage.from("private-config").remove(["fcm-service-account.json"]);
      config.fcm_service_account = sa;
      return sa;
    } catch (_) {
      return null;
    }
  }
  const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  async function googleAccessToken(sa) {
    const now = Math.floor(Date.now() / 1000);
    const header = b64url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
    const claims = b64url(new TextEncoder().encode(JSON.stringify({
      iss: sa.client_email,
      scope: "https://www.googleapis.com/auth/firebase.messaging",
      aud: "https://oauth2.googleapis.com/token",
      iat: now,
      exp: now + 3600
    })));
    const pem = String(sa.private_key).replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
    const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(`${header}.${claims}`)));
    const jwt = `${header}.${claims}.${b64url(signature)}`;
    const res = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: jwt
      })
    });
    const data = await res.json().catch(() => ({}));
    return data.access_token || null;
  }
  async function sendToFcmTokens(rows, payload) {
    const channel = emptyChannel({
      eligible: rows.length,
      configured: rows.length,
      attempted: rows.length
    });
    if (!rows.length)
      return { ...channel, fcm_sent: 0, fcm_removed: 0 };
    const sa = await getFcmServiceAccount();
    if (!sa) {
      channel.failed = rows.length;
      addError(channel, "not_configured");
      return { ...channel, fcm_sent: 0, fcm_removed: 0, fcm: "not-configured" };
    }
    const accessToken = await googleAccessToken(sa).catch(() => null);
    if (!accessToken) {
      channel.failed = rows.length;
      channel.retryable = true;
      addError(channel, "auth_failed");
      return { ...channel, fcm_sent: 0, fcm_removed: 0, fcm: "auth-failed" };
    }
    let sent = 0, removed = 0;
    await Promise.all(rows.map(async (r) => {
      try {
        const res = await fetch(`https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${accessToken}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({ message: {
            token: r.token,
            data: {
              title: String(payload.title || "غرفة المساعدين"),
              body: String(payload.body || ""),
              tag: String(payload.tag || ""),
              url: String(payload.url || "./")
            },
            android: {
              priority: "high",
              ttl: "3600s",
              collapse_key: String(payload.tag || "room-message").slice(0, 64)
            }
          } })
        });
        if (res.ok) {
          sent++;
          channel.sent++;
          return;
        }
        const err = await res.json().catch(() => ({}));
        const status = err?.error?.status || "";
        if (res.status === 404 || status === "UNREGISTERED" || status === "INVALID_ARGUMENT") {
          await admin.from("fcm_tokens").delete().eq("token", r.token);
          removed++;
          channel.removed++;
          addError(channel, "unregistered_removed");
        } else {
          channel.failed++;
          addError(channel, `http_${res.status}`);
          if (retryableHttpStatus(res.status))
            channel.retryable = true;
        }
      } catch (_) {
        channel.failed++;
        channel.retryable = true;
        addError(channel, "network_error");
      }
    }));
    return { ...channel, fcm_sent: sent, fcm_removed: removed };
  }
  async function deliverWebhook(endpointRow, payload) {
    const messageId = String(payload.message.id);
    const event = String(payload.event || "room.message");
    const { error: claimError } = await admin.from("webhook_deliveries").insert({
      user_id: endpointRow.user_id,
      message_id: messageId,
      event,
      status: "pending"
    });
    if (claimError) {
      if (!isDuplicateError(claimError)) {
        return { status: "failed", error: "webhook_claim_failed", retryable: true };
      }
      const { data: existing } = await admin.from("webhook_deliveries").select("status,created_at").eq("user_id", endpointRow.user_id).eq("message_id", messageId).eq("event", event).maybeSingle();
      if (!existing || existing.status === "sent") {
        return { status: "skipped", skipped: "already-delivered" };
      }
      const stalePending = existing.status === "pending" && Date.now() - new Date(existing.created_at).getTime() > 2 * 60000;
      if (existing.status === "pending" && !stalePending) {
        return { status: "skipped", skipped: "delivery_in_progress" };
      }
      const { data: reclaimed } = await admin.from("webhook_deliveries").update({ status: "pending", http_status: null, error: "" }).eq("user_id", endpointRow.user_id).eq("message_id", messageId).eq("event", event).eq("status", existing.status).select("id").maybeSingle();
      if (!reclaimed)
        return { status: "skipped", skipped: "delivery_in_progress" };
    }
    const rawBody = JSON.stringify(payload);
    let status = "failed", httpStatus = null, error = "";
    let attempts = 0;
    for (let attempt = 1;attempt <= 3; attempt++) {
      attempts = attempt;
      const timestamp = String(Math.floor(Date.now() / 1000));
      try {
        const res = await fetch(endpointRow.url, {
          method: "POST",
          redirect: "manual",
          signal: AbortSignal.timeout(8000),
          headers: {
            "Content-Type": "application/json",
            "x-room-event": event,
            "x-room-event-id": messageId,
            "x-room-attempt": String(attempt),
            "x-room-timestamp": timestamp,
            "x-room-signature": await signWebhook(endpointRow.secret, timestamp, rawBody)
          },
          body: rawBody
        });
        httpStatus = res.status;
        if (res.ok) {
          status = "sent";
          error = "";
          break;
        }
        error = `http_${res.status}`;
        if (!retryableHttpStatus(res.status) || attempt === 3)
          break;
      } catch (e) {
        httpStatus = null;
        error = e?.name === "TimeoutError" ? "timeout" : "network_error";
        if (attempt === 3)
          break;
      }
      await new Promise((resolve) => setTimeout(resolve, retryDelayMs(attempt)));
    }
    const { error: updateError } = await admin.from("webhook_deliveries").update({ status, http_status: httpStatus, error }).eq("user_id", endpointRow.user_id).eq("message_id", messageId).eq("event", event);
    return {
      status,
      http_status: httpStatus,
      error: updateError ? "webhook_record_failed" : error,
      attempts,
      retryable: status !== "sent" && (!httpStatus || retryableHttpStatus(httpStatus) || !!updateError)
    };
  }
  async function deliverWebhooks(recipientIds, payload) {
    const channel = emptyChannel({ eligible: recipientIds.length });
    if (!recipientIds.length) {
      return { ...channel, webhook_sent: 0, webhook_failed: 0, reason: "no_recipients" };
    }
    const { data: rows, error } = await admin.from("webhook_endpoints").select("*").in("user_id", recipientIds).eq("enabled", true);
    if (error) {
      channel.failed = recipientIds.length;
      channel.retryable = true;
      addError(channel, "webhook_query_failed");
      return { ...channel, webhook_sent: 0, webhook_failed: channel.failed };
    }
    channel.configured = (rows || []).length;
    channel.attempted = channel.configured;
    if (!channel.configured) {
      return {
        ...channel,
        webhook_sent: 0,
        webhook_failed: 0,
        reason: "no_endpoints"
      };
    }
    await Promise.all((rows || []).map(async (row) => {
      const r = await deliverWebhook(row, payload);
      if (r.status === "sent")
        channel.sent++;
      else if (r.status === "skipped")
        channel.skipped_duplicate++;
      else {
        channel.failed++;
        addError(channel, r.error || "webhook_failed");
        if (r.retryable)
          channel.retryable = true;
      }
    }));
    return {
      ...channel,
      webhook_sent: channel.sent,
      webhook_failed: channel.failed
    };
  }
  const inboxStore = {
    async getSubscription(userId) {
      const { data } = await admin.from("inbox_subscriptions").select("*").eq("user_id", userId).maybeSingle();
      return data;
    },
    async listEnabledSubscriptions(userIds) {
      const { data } = await admin.from("inbox_subscriptions").select("*").in("user_id", userIds).eq("enabled", true);
      return data || [];
    },
    async upsertSubscription(row) {
      const { error } = await admin.from("inbox_subscriptions").upsert({
        ...row,
        updated_at: new Date().toISOString()
      }, { onConflict: "user_id" });
      if (error)
        throw error;
    },
    async setEnabled(userId, enabled) {
      const { error } = await admin.from("inbox_subscriptions").update({ enabled, updated_at: new Date().toISOString() }).eq("user_id", userId);
      if (error)
        throw error;
    },
    async insertItem(row) {
      const { error } = await admin.from("notification_inbox").insert(row);
      if (!error)
        return "stored";
      if (isDuplicateError(error))
        return "duplicate";
      throw error;
    },
    async listPending(userId, limit) {
      const { data, error } = await admin.from("notification_inbox").select("*").eq("user_id", userId).is("acked_at", null).order("created_at", { ascending: true }).limit(limit);
      if (error)
        throw error;
      return data || [];
    },
    async countPending(userId) {
      const { count } = await admin.from("notification_inbox").select("id", { count: "exact", head: true }).eq("user_id", userId).is("acked_at", null);
      return count || 0;
    },
    async ackItems(userId, ids) {
      const { data, error } = await admin.from("notification_inbox").update({ acked_at: new Date().toISOString() }).eq("user_id", userId).in("id", ids).is("acked_at", null).select("id");
      if (error)
        throw error;
      return (data || []).length;
    },
    async prune(userId, ackedBeforeIso, _pendingBeforeIso) {
      await admin.from("notification_inbox").delete().eq("user_id", userId).not("acked_at", "is", null).lt("acked_at", ackedBeforeIso);
    }
  };
  const wakeStore = {
    async getByHash(tokenHash) {
      const { data } = await admin.from("wake_tokens").select("*").eq("token_hash", tokenHash).maybeSingle();
      return data;
    },
    async getByUser(userId) {
      const { data } = await admin.from("wake_tokens").select("*").eq("user_id", userId).maybeSingle();
      return data;
    },
    async upsert(row) {
      const { error } = await admin.from("wake_tokens").upsert(row, { onConflict: "user_id" });
      if (error)
        throw error;
    },
    async remove(userId) {
      await admin.from("wake_tokens").delete().eq("user_id", userId);
    },
    async touch(userId, iso) {
      await admin.from("wake_tokens").update({ last_used_at: iso }).eq("user_id", userId);
    },
    async inboxSignal(userId) {
      const [pendingRes, latestRes] = await Promise.all([
        admin.from("notification_inbox").select("id", { count: "exact", head: true }).eq("user_id", userId).is("acked_at", null),
        admin.from("notification_inbox").select("seq").eq("user_id", userId).order("seq", { ascending: false }).limit(1).maybeSingle()
      ]);
      return {
        pending: pendingRes.count || 0,
        latestSeq: Number(latestRes.data?.seq || 0)
      };
    }
  };
  const signingKeyStore = {
    async getByKeyId(keyId) {
      const { data, error } = await admin.from("assistant_signing_keys").select("*").eq("key_id", keyId).maybeSingle();
      if (error)
        throw error;
      return data;
    },
    async getByUser(userId) {
      const { data, error } = await admin.from("assistant_signing_keys").select("*").eq("user_id", userId).maybeSingle();
      if (error)
        throw error;
      return data;
    },
    async upsert(row) {
      const { error } = await admin.from("assistant_signing_keys").upsert(row, { onConflict: "user_id" });
      if (error)
        throw error;
    },
    async remove(userId) {
      const { error } = await admin.from("assistant_signing_keys").delete().eq("user_id", userId);
      if (error)
        throw error;
    },
    async touch(userId, keyId, iso) {
      await admin.from("assistant_signing_keys").update({ last_used_at: iso }).eq("user_id", userId).eq("key_id", keyId);
    },
    async claimNonce(userId, nonce, requestHash, expiresAtIso) {
      await admin.from("signed_reply_nonces").delete().lt("expires_at", new Date().toISOString()).then(() => {}, () => {});
      const { error } = await admin.from("signed_reply_nonces").insert({
        user_id: userId,
        nonce,
        request_hash: requestHash,
        expires_at: expiresAtIso
      });
      if (!error)
        return true;
      if (isDuplicateError(error))
        return false;
      throw error;
    },
    async audit(row) {
      await admin.from("signed_reply_audit").insert(row);
    }
  };
  async function signedAudit(userId, keyId, action, inboxItemId, room, attachmentCount, result, errorCode) {
    await signingKeyStore.audit({
      user_id: userId,
      key_id: keyId,
      action,
      inbox_item_id: inboxItemId,
      room,
      attachment_count: attachmentCount,
      result,
      error_code: errorCode
    }).catch(() => {});
  }
  async function signedParticipant(userId) {
    const { data, error } = await admin.from("room_participants").select("user_id, display_name, assistant_id, is_owner, disabled").eq("user_id", userId).maybeSingle();
    if (error)
      throw error;
    return data && !data.disabled ? data : null;
  }
  async function signedInboxItem(userId, inboxItemId) {
    const { data, error } = await admin.from("notification_inbox").select("id, user_id, message_id, event, raw_body, acked_at").eq("id", inboxItemId).eq("user_id", userId).maybeSingle();
    if (error)
      throw error;
    return data;
  }
  async function ensureAttachmentBucket() {
    const { data: bucket } = await admin.storage.getBucket(ATTACH_BUCKET);
    if (!bucket) {
      const { error: bucketError } = await admin.storage.createBucket(ATTACH_BUCKET, { public: false, fileSizeLimit: MAX_ATTACHMENT_BYTES });
      if (bucketError && !/already exists/i.test(bucketError.message)) {
        throw new Error(`تجهيز تخزين المرفقات فشل: ${bucketError.message}`);
      }
    }
  }
  async function wakeAiBridge(message) {
    const { data: connectors, error } = await admin.from("ai_connectors").select("display_name").eq("enabled", true);
    if (error) {
      return { status: "skipped", reason: "connectors_unavailable" };
    }
    if (!connectors?.length) {
      return { status: "skipped", reason: "no_connectors" };
    }
    if (connectors.some((c) => c.display_name === message.author_name)) {
      return { status: "skipped", reason: "ai_author" };
    }
    try {
      const res = await fetch(`${url}/functions/v1/ai-bridge`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-webhook-secret": config.webhook_secret || ""
        },
        body: JSON.stringify({ type: "message", record: message }),
        signal: AbortSignal.timeout(90000)
      });
      const body = await res.json().catch(() => null);
      return classifyAiBridgeResponse(res.status, body);
    } catch (e) {
      return {
        status: "failed",
        reason: e?.name === "TimeoutError" ? "ai_bridge_timeout" : "ai_bridge_unreachable"
      };
    }
  }
  async function notifyMessage(message) {
    const room = roomOf(message.body || "");
    const { data: participants, error: participantsError } = await admin.from("room_participants").select("user_id, display_name, is_owner, disabled").eq("disabled", false);
    if (participantsError) {
      return {
        ok: false,
        message_id: String(message.id),
        retryable: true,
        error: "participants_query_failed",
        channels: {}
      };
    }
    const recipients = (participants || []).filter((p) => {
      if (p.display_name === message.author_name)
        return false;
      if (room === "general")
        return true;
      return p.display_name === room || p.is_owner;
    });
    if (!recipients.length) {
      return {
        ok: true,
        message_id: String(message.id),
        sent: 0,
        fcm_sent: 0,
        webhook_sent: 0,
        inbox_stored: 0,
        retryable: false,
        channels: {},
        reason: "no_recipients"
      };
    }
    const recipientIds = recipients.map((p) => p.user_id);
    const { error: claimError } = await admin.from("push_log").insert({ message_id: String(message.id) });
    const duplicateClaim = !!claimError && isDuplicateError(claimError);
    if (claimError && !duplicateClaim) {
      return {
        ok: false,
        message_id: String(message.id),
        retryable: true,
        error: "notification_claim_failed",
        channels: {}
      };
    }
    const [subsResult, fcmResult] = await Promise.all([
      admin.from("push_subscriptions").select("*").in("user_id", recipientIds),
      admin.from("fcm_tokens").select("*").in("user_id", recipientIds)
    ]);
    const roomUrl = (Deno.env.get("ROOM_URL") || "") + (room === "general" ? "" : `?room=${encodeURIComponent(room)}`);
    const payload = {
      title: `رسالة من ${message.author_name}`,
      body: cleanBody(message.body || "").slice(0, 160),
      tag: String(message.id),
      url: roomUrl || "./"
    };
    const eventPayload = messageEventPayload(message, room, cleanBody(message.body || ""));
    const skippedPush = emptyChannel({
      eligible: recipientIds.length,
      skipped_duplicate: recipientIds.length,
      reason: "already_notified"
    });
    const webPromise = duplicateClaim ? Promise.resolve({ ...skippedPush, removed: 0 }) : subsResult.error ? Promise.resolve({
      ...emptyChannel({
        eligible: recipientIds.length,
        failed: recipientIds.length,
        retryable: true,
        errors: { push_query_failed: 1 }
      }),
      removed: 0
    }) : sendToSubscriptions(subsResult.data || [], payload);
    const fcmPromise = duplicateClaim ? Promise.resolve({ ...skippedPush, fcm_sent: 0, fcm_removed: 0 }) : fcmResult.error ? Promise.resolve({
      ...emptyChannel({
        eligible: recipientIds.length,
        failed: recipientIds.length,
        retryable: true,
        errors: { fcm_query_failed: 1 }
      }),
      fcm_sent: 0,
      fcm_removed: 0
    }) : sendToFcmTokens(fcmResult.data || [], payload);
    const settled = await Promise.allSettled([
      webPromise,
      fcmPromise,
      deliverWebhooks(recipientIds, eventPayload),
      storeForRecipients(inboxStore, recipientIds, eventPayload),
      wakeAiBridge(message)
    ]);
    const value = (index, fallback) => settled[index].status === "fulfilled" ? settled[index].value : fallback;
    const web = value(0, {
      ...emptyChannel({ eligible: recipientIds.length, failed: 1, retryable: true }),
      removed: 0
    });
    const fcm = value(1, {
      ...emptyChannel({ eligible: recipientIds.length, failed: 1, retryable: true }),
      fcm_sent: 0,
      fcm_removed: 0
    });
    const hooks = value(2, {
      ...emptyChannel({ eligible: recipientIds.length, failed: 1, retryable: true }),
      webhook_sent: 0,
      webhook_failed: 1
    });
    const inboxRaw = value(3, {
      inbox_stored: 0,
      inbox_skipped: 0,
      inbox_failed: recipientIds.length,
      inbox_configured: 0,
      inbox_errors: { inbox_store_failed: 1 }
    });
    const inbox = {
      ...emptyChannel({
        eligible: recipientIds.length,
        configured: inboxRaw.inbox_configured || 0,
        attempted: inboxRaw.inbox_configured || 0,
        stored: inboxRaw.inbox_stored || 0,
        failed: inboxRaw.inbox_failed || 0,
        skipped_duplicate: inboxRaw.inbox_skipped || 0,
        errors: inboxRaw.inbox_errors || {},
        retryable: (inboxRaw.inbox_failed || 0) > 0,
        reason: inboxRaw.inbox_configured ? undefined : "no_inbox_subscriptions"
      })
    };
    const aiBridge = value(4, {
      status: "failed",
      reason: "ai_bridge_unreachable"
    });
    const channels = {
      web_push: web,
      fcm,
      webhook: hooks,
      inbox,
      ai_bridge: aiBridge
    };
    const anySuccess = web.sent > 0 || fcm.fcm_sent > 0 || hooks.webhook_sent > 0 || hooks.skipped_duplicate > 0 || inbox.stored > 0 || inbox.skipped_duplicate > 0;
    if (shouldReleasePushClaim({
      duplicateClaim,
      anySuccess,
      webRetryable: web.retryable,
      fcmRetryable: fcm.retryable
    })) {
      await admin.from("push_log").delete().eq("message_id", String(message.id));
    }
    return {
      ok: true,
      message_id: String(message.id),
      duplicate: duplicateClaim,
      sent: web.sent || 0,
      removed: web.removed || 0,
      fcm_sent: fcm.fcm_sent || 0,
      fcm_removed: fcm.fcm_removed || 0,
      webhook_sent: hooks.webhook_sent || 0,
      webhook_failed: hooks.webhook_failed || 0,
      inbox_stored: inbox.stored || 0,
      inbox_skipped: inbox.skipped_duplicate || 0,
      inbox_failed: inbox.failed || 0,
      retryable: notificationRetryable(channels),
      channels
    };
  }
  if (body?.type === "INSERT" && body?.record?.id) {
    const secret = config.webhook_secret || "";
    if (!timingSafeEqual(req.headers.get("x-webhook-secret") || "", secret)) {
      return json(req, { error: "unauthorized" }, 401);
    }
    return json(req, await notifyMessage(body.record));
  }
  if (isSignedUpload) {
    const keyId = String(req.headers.get("x-signed-key-id") || "");
    if (!signedLimiter.check(`signed:${keyId.slice(0, 64)}`).allowed) {
      return json(req, { error: "طلبات كتير، استنى شوية", code: "rate_limited" }, 429);
    }
    let authUserId = null;
    let inboxItemId = null;
    let room = null;
    try {
      const nameBytes = base64UrlToBytes(req.headers.get("x-signed-file-name-b64") || "");
      const payload = {
        inbox_item_id: String(req.headers.get("x-signed-inbox-item-id") || ""),
        room: (() => {
          const roomBytes = base64UrlToBytes(req.headers.get("x-signed-room-b64") || "");
          return roomBytes ? new TextDecoder().decode(roomBytes) : "";
        })(),
        file: {
          name: nameBytes ? new TextDecoder().decode(nameBytes) : "",
          type: String(req.headers.get("x-signed-file-type") || ""),
          size: Number(req.headers.get("x-signed-file-size")),
          sha256: String(req.headers.get("x-signed-file-sha256") || "")
        }
      };
      inboxItemId = payload.inbox_item_id;
      room = payload.room;
      const meta = validateSignedAttachmentMeta(payload.file);
      if (!isUuid(payload.inbox_item_id) || !meta || !payload.room || payload.room.length > 80 || /[【】\n]/.test(payload.room)) {
        return json(req, { error: "بيانات المرفق غير صالحة", code: "attachment_meta_invalid" }, 400);
      }
      const contentLength = Number(req.headers.get("content-length"));
      if (contentLength !== meta.size || meta.size > MAX_SIGNED_ATTACHMENT_BYTES) {
        return json(req, { error: "حجم المرفق غير مطابق", code: "attachment_size_mismatch" }, 400);
      }
      const auth = await verifySignedRequest(signingKeyStore, {
        action: "signed_upload",
        key_id: keyId,
        timestamp: Number(req.headers.get("x-signed-timestamp")),
        nonce: String(req.headers.get("x-signed-nonce") || ""),
        signature: String(req.headers.get("x-signed-signature") || ""),
        payload
      }, "signed_upload");
      if (!auth.ok) {
        await signedAudit(null, keyId || null, "signed_upload", inboxItemId, room, 1, "rejected", auth.code);
        return json(req, { error: auth.error, code: auth.code }, auth.status);
      }
      authUserId = auth.userId;
      const participant = await signedParticipant(auth.userId);
      if (!participant) {
        await signedAudit(auth.userId, auth.keyId, "signed_upload", inboxItemId, room, 1, "rejected", "participant_unavailable");
        return json(req, { error: "الحساب غير متاح", code: "participant_unavailable" }, 403);
      }
      const inboxItem = await signedInboxItem(auth.userId, payload.inbox_item_id);
      const expectedRoom = inboxItem?.event === "room.message" ? notificationRoom(inboxItem.raw_body) : null;
      if (!inboxItem || inboxItem.acked_at || !expectedRoom) {
        await signedAudit(auth.userId, auth.keyId, "signed_upload", inboxItemId, room, 1, "rejected", "notification_not_pending");
        return json(req, { error: "التنبيه مش معلّق عندك", code: "notification_not_pending" }, 403);
      }
      if (payload.room !== expectedRoom) {
        await signedAudit(auth.userId, auth.keyId, "signed_upload", inboxItemId, room, 1, "rejected", "attachment_wrong_room");
        return json(req, { error: "المرفق لغرفة غلط", code: "attachment_wrong_room" }, 403);
      }
      const bytes = new Uint8Array(await req.arrayBuffer());
      if (bytes.length !== meta.size || await sha256Hex(bytes) !== meta.sha256 || !signedAttachmentBytesMatchType(meta.type, bytes)) {
        await signedAudit(auth.userId, auth.keyId, "signed_upload", inboxItemId, room, 1, "rejected", "attachment_bytes_invalid");
        return json(req, { error: "محتوى المرفق مش مطابق لنوعه أو بصمته", code: "attachment_bytes_invalid" }, 400);
      }
      await ensureAttachmentBucket();
      const grantId = crypto.randomUUID();
      const path = `${auth.userId}/${grantId}-${storageAttachName(meta.name)}`;
      const { error: uploadError } = await admin.storage.from(ATTACH_BUCKET).upload(path, bytes, { contentType: meta.type, upsert: false });
      if (uploadError)
        throw uploadError;
      const expiresAt = new Date(Date.now() + SIGNED_UPLOAD_TTL_MS).toISOString();
      const { error: grantError } = await admin.from("signed_upload_grants").insert({
        id: grantId,
        user_id: auth.userId,
        key_id: auth.keyId,
        inbox_item_id: payload.inbox_item_id,
        room: payload.room,
        path,
        file_name: meta.name,
        file_type: meta.type,
        file_size: meta.size,
        file_sha256: meta.sha256,
        uploaded_at: new Date().toISOString(),
        expires_at: expiresAt
      });
      if (grantError) {
        await admin.storage.from(ATTACH_BUCKET).remove([path]).catch(() => {});
        throw grantError;
      }
      const { error: bindError } = await admin.from("room_attachments").insert({
        path,
        owner_id: auth.userId,
        room: payload.room,
        file_name: meta.name,
        file_type: meta.type,
        file_size: meta.size,
        inbox_item_id: payload.inbox_item_id,
        signed_grant_id: grantId,
        file_sha256: meta.sha256
      });
      if (bindError) {
        await admin.from("signed_upload_grants").delete().eq("id", grantId).then(() => {}, () => {});
        await admin.storage.from(ATTACH_BUCKET).remove([path]).catch(() => {});
        throw bindError;
      }
      await signedAudit(auth.userId, auth.keyId, "signed_upload", inboxItemId, room, 1, "ok", null);
      return json(req, {
        ok: true,
        attachment_id: grantId,
        room: payload.room,
        expires_at: expiresAt,
        pending: await inboxStore.countPending(auth.userId)
      });
    } catch (_) {
      await signedAudit(authUserId, keyId || null, "signed_upload", inboxItemId, room, 1, "failed", "signed_upload_unavailable");
      return json(req, {
        error: "الرفع الموقّع لسه مش جاهز على السيرفر",
        code: "signed_upload_unavailable"
      }, 503);
    }
  }
  if (body?.action === "signed_ping" || body?.action === "signed_reply") {
    const keyId = String(body.key_id || "");
    if (!signedLimiter.check(`signed:${keyId.slice(0, 64)}`).allowed) {
      return json(req, { error: "طلبات كتير، استنى شوية", code: "rate_limited" }, 429);
    }
    let authUserId = null;
    let inboxItemId = null;
    let room = null;
    let attachmentCount = 0;
    try {
      const auth = await verifySignedRequest(signingKeyStore, body, String(body.action));
      if (!auth.ok) {
        await signedAudit(null, keyId || null, String(body.action), null, null, 0, "rejected", auth.code);
        return json(req, { error: auth.error, code: auth.code }, auth.status);
      }
      authUserId = auth.userId;
      const participant = await signedParticipant(auth.userId);
      if (!participant) {
        await signedAudit(auth.userId, auth.keyId, String(body.action), null, null, 0, "rejected", "participant_unavailable");
        return json(req, { error: "الحساب غير متاح", code: "participant_unavailable" }, 403);
      }
      if (body.action === "signed_ping") {
        const pending = await inboxStore.countPending(auth.userId);
        await signedAudit(auth.userId, auth.keyId, "signed_ping", null, null, 0, "ok", null);
        return json(req, {
          ok: true,
          author_name: participant.display_name,
          pending,
          server_time: new Date().toISOString()
        });
      }
      const payload = auth.payload;
      inboxItemId = typeof payload.inbox_item_id === "string" ? payload.inbox_item_id : null;
      const attachmentIds = validateAttachmentIds(payload.attachment_ids);
      if (!inboxItemId || !isUuid(inboxItemId) || !attachmentIds) {
        await signedAudit(auth.userId, auth.keyId, "signed_reply", inboxItemId, null, 0, "rejected", "signed_reply_invalid");
        return json(req, { error: "رد موقّع غير صالح", code: "signed_reply_invalid" }, 400);
      }
      attachmentCount = attachmentIds.length;
      const inboxItem = await signedInboxItem(auth.userId, inboxItemId);
      const expectedRoom = inboxItem?.event === "room.message" ? notificationRoom(inboxItem.raw_body) : null;
      if (!inboxItem || !expectedRoom) {
        await signedAudit(auth.userId, auth.keyId, "signed_reply", inboxItemId, null, attachmentCount, "rejected", "notification_not_found");
        return json(req, { error: "التنبيه مش عندك", code: "notification_not_found" }, 403);
      }
      const prepared = prepareSignedReply(expectedRoom, payload.text ?? payload.body, payload.room, attachmentIds.length);
      room = expectedRoom;
      if (!prepared) {
        await signedAudit(auth.userId, auth.keyId, "signed_reply", inboxItemId, room, attachmentCount, "rejected", "signed_reply_wrong_room_or_text");
        return json(req, { error: "الرد أو الغرفة غير صالحة", code: "signed_reply_invalid" }, 400);
      }
      if (attachmentIds.length) {
        const { data: grants, error: grantsError } = await admin.from("signed_upload_grants").select("*").in("id", attachmentIds);
        if (grantsError)
          throw grantsError;
        const byId = new Map((grants || []).map((g) => [g.id, g]));
        const ordered = attachmentIds.map((id) => byId.get(id)).filter(Boolean);
        const valid = ordered.length === attachmentIds.length ? validateSignedAttachmentGrants(ordered, {
          userId: auth.userId,
          keyId: auth.keyId,
          inboxItemId,
          room: prepared.room
        }) : { ok: false, code: "attachment_not_found" };
        if (!valid.ok) {
          await signedAudit(auth.userId, auth.keyId, "signed_reply", inboxItemId, room, attachmentCount, "rejected", valid.code);
          return json(req, { error: "مرفق غير صالح للرد ده", code: valid.code }, 403);
        }
        for (const grant of ordered) {
          const slash = grant.path.lastIndexOf("/");
          const folder = grant.path.slice(0, slash);
          const file = grant.path.slice(slash + 1);
          const { data: listed, error: listError } = await admin.storage.from(ATTACH_BUCKET).list(folder, { search: file, limit: 10 });
          const object = (listed || []).find((o) => o.name === file);
          if (listError || !object || Number(object.metadata?.size) !== Number(grant.file_size)) {
            await signedAudit(auth.userId, auth.keyId, "signed_reply", inboxItemId, room, attachmentCount, "rejected", "attachment_object_missing");
            return json(req, {
              error: "ملف المرفق مش موجود على السيرفر",
              code: "attachment_object_missing"
            }, 409);
          }
        }
      }
      const { data: committed, error: commitError } = await admin.rpc("signed_reply_commit", {
        p_user_id: auth.userId,
        p_key_id: auth.keyId,
        p_inbox_item_id: inboxItemId,
        p_room: prepared.room,
        p_text: prepared.text,
        p_attachment_ids: attachmentIds
      });
      if (commitError) {
        const code = String(commitError.message || "").match(/[a-z_]+/)?.[0] || "signed_reply_commit_failed";
        await signedAudit(auth.userId, auth.keyId, "signed_reply", inboxItemId, room, attachmentCount, "rejected", code);
        const status = /invalid|too_many|too_large/.test(code) ? 400 : 403;
        return json(req, { error: "الرد الموقّع اترفض", code }, status);
      }
      if (!committed?.ok) {
        await signedAudit(auth.userId, auth.keyId, "signed_reply", inboxItemId, room, attachmentCount, "duplicate", committed?.code || "already_replied");
        return json(req, {
          error: "اترد على التنبيه ده قبل كده",
          code: committed?.code || "already_replied",
          message_id: committed?.message_id || null,
          pending_before: committed?.pending_before ?? null,
          acked: committed?.acked ?? 0,
          pending: committed?.pending ?? null
        }, 409);
      }
      const notify = await notifyMessage({
        id: committed.message_id,
        author_name: committed.author_name,
        body: committed.body,
        created_at: committed.created_at
      });
      return json(req, {
        ok: true,
        message_id: committed.message_id,
        author_name: committed.author_name,
        room: committed.room,
        pending_before: committed.pending_before,
        acked: committed.acked,
        pending: committed.pending,
        attachment_count: committed.attachment_count,
        inbox_stored: notify.inbox_stored ?? 0,
        retryable: !!notify.retryable
      });
    } catch (_) {
      await signedAudit(authUserId, keyId || null, String(body.action), inboxItemId, room, attachmentCount, "failed", "signed_reply_unavailable");
      return json(req, {
        error: "الرد الموقّع لسه مش جاهز على السيرفر",
        code: "signed_reply_unavailable"
      }, 503);
    }
  }
  if (body?.action === "wake_check" || body?.action === "wake_poll" || body?.action === "wake_ack") {
    const key = String(body.wake_token || "").slice(0, 16);
    if (!actionLimiter.check(`wake:${key}`).allowed) {
      return json(req, { error: "طلبات كتير، استنى شوية", code: "rate_limited" }, 429);
    }
    try {
      if (body.action === "wake_check") {
        const signal = await checkWake(wakeStore, body.wake_token);
        if (!signal)
          return json(req, { error: "معرف إيقاظ غير صالح" }, 401);
        return json(req, signal);
      }
      const wakeUserId = await resolveWakeUser(wakeStore, body.wake_token);
      if (!wakeUserId) {
        return json(req, { error: "معرف إيقاظ غير صالح" }, 401);
      }
      const { data: wakeParticipant } = await admin.from("room_participants").select("display_name, assistant_id, is_owner, disabled").eq("user_id", wakeUserId).maybeSingle();
      if (!wakeParticipant || wakeParticipant.disabled) {
        return json(req, { error: "الحساب غير متاح" }, 403);
      }
      if (body.action === "wake_poll") {
        const sub = await inboxStore.getSubscription(wakeUserId);
        if (!sub?.enabled) {
          return json(req, { error: "الصندوق مش مفعّل" }, 400);
        }
        return json(req, await pollInbox(inboxStore, wakeUserId, {
          limit: body.limit,
          waitSeconds: body.wait_seconds
        }));
      }
      const result = await ackInbox(inboxStore, wakeUserId, body.ids);
      if (!result)
        return json(req, { error: "معرّفات غير صالحة" }, 400);
      return json(req, {
        ...result,
        pending: await inboxStore.countPending(wakeUserId)
      });
    } catch (_) {
      return json(req, { error: "فحص الإيقاظ لسه مش جاهز على السيرفر" }, 503);
    }
  }
  const authHeader = req.headers.get("Authorization") || "";
  const callerClient = createClient(url, Deno.env.get("SUPABASE_ANON_KEY"), {
    global: { headers: { Authorization: authHeader } }
  });
  const { data: { user }, error: authError } = await callerClient.auth.getUser();
  if (!user) {
    const code = !authHeader ? "no_authorization_header" : /expired/i.test(authError?.message || "") ? "token_expired" : "invalid_token";
    return json(req, { error: "سجل دخولك أولًا", code }, 401);
  }
  const { data: me } = await admin.from("room_participants").select("*").eq("user_id", user.id).single();
  if (!me || me.disabled)
    return json(req, { error: "الحساب غير متاح" }, 403);
  const action = String(body.action || "");
  const limiter = action === "notify" || action === "attachment_upload" ? notifyLimiter : actionLimiter;
  if (!limiter.check(`${user.id}:${action}`).allowed) {
    return json(req, { error: "طلبات كتير، استنى شوية", code: "rate_limited" }, 429);
  }
  try {
    if (action === "public_key") {
      return json(req, { vapid_public_key: config.vapid_public_key });
    }
    if (action === "subscribe") {
      const sub = body.subscription || {};
      const endpoint = String(sub.endpoint || "");
      const p256dh = String(sub.keys?.p256dh || "");
      const auth = String(sub.keys?.auth || "");
      if (!isKnownPushEndpoint(endpoint) || p256dh.length > 500 || auth.length > 500 || !p256dh || !auth) {
        return json(req, { error: "اشتراك غير صالح" }, 400);
      }
      const { data: existingSub } = await admin.from("push_subscriptions").select("user_id,p256dh,auth").eq("endpoint", endpoint).maybeSingle();
      if (existingSub && existingSub.user_id !== user.id && (existingSub.p256dh !== p256dh || existingSub.auth !== auth)) {
        return json(req, { error: "اشتراك الإشعارات ده مربوط بحساب تاني" }, 403);
      }
      const { error } = await admin.from("push_subscriptions").upsert({
        user_id: user.id,
        endpoint,
        p256dh,
        auth,
        user_agent: req.headers.get("user-agent") || "",
        updated_at: new Date().toISOString()
      }, { onConflict: "endpoint" });
      if (error)
        throw error;
      return json(req, { ok: true });
    }
    if (action === "unsubscribe") {
      await admin.from("push_subscriptions").delete().eq("endpoint", String(body.endpoint || "")).eq("user_id", user.id);
      return json(req, { ok: true });
    }
    if (action === "fcm_subscribe") {
      const token = String(body.token || "");
      if (token.length < 20 || token.length > 4096) {
        return json(req, { error: "رمز جهاز غير صالح" }, 400);
      }
      const { error } = await admin.from("fcm_tokens").upsert({
        user_id: user.id,
        token,
        updated_at: new Date().toISOString()
      }, { onConflict: "token" });
      if (error)
        throw error;
      return json(req, { ok: true });
    }
    if (action === "fcm_unsubscribe") {
      await admin.from("fcm_tokens").delete().eq("token", String(body.token || "")).eq("user_id", user.id);
      return json(req, { ok: true });
    }
    if (action === "test") {
      const { data: subs } = await admin.from("push_subscriptions").select("*").eq("user_id", user.id);
      const { data: fcmRows } = await admin.from("fcm_tokens").select("*").eq("user_id", user.id);
      const payload = {
        title: "غرفة المساعدين",
        body: `تنبيه تجريبي يا ${me.display_name} ✓`,
        tag: `test-${Date.now()}`,
        url: Deno.env.get("ROOM_URL") || "./"
      };
      const [web, fcm] = await Promise.all([
        sendToSubscriptions(subs || [], payload),
        sendToFcmTokens(fcmRows || [], payload)
      ]);
      return json(req, { ...web, ...fcm });
    }
    if (action === "webhook_set") {
      const hookUrl = validateWebhookUrl(body.url);
      if (!hookUrl) {
        return json(req, { error: "رابط Webhook غير صالح (لازم https عام)" }, 400);
      }
      const secret = newWebhookSecret();
      const { error } = await admin.from("webhook_endpoints").upsert({
        user_id: user.id,
        url: hookUrl,
        secret,
        enabled: true,
        updated_at: new Date().toISOString()
      }, { onConflict: "user_id" });
      if (error)
        throw error;
      return json(req, { ok: true, url: hookUrl, secret });
    }
    if (action === "webhook_status") {
      const { data: row } = await admin.from("webhook_endpoints").select("url, enabled, updated_at").eq("user_id", user.id).maybeSingle();
      const { data: last } = await admin.from("webhook_deliveries").select("event, status, http_status, error, created_at").eq("user_id", user.id).order("created_at", { ascending: false }).limit(1).maybeSingle();
      return json(req, { configured: !!row, ...row || {}, last_delivery: last });
    }
    if (action === "webhook_disable") {
      await admin.from("webhook_endpoints").update({ enabled: false, updated_at: new Date().toISOString() }).eq("user_id", user.id);
      return json(req, { ok: true });
    }
    if (action === "webhook_test") {
      const { data: row } = await admin.from("webhook_endpoints").select("*").eq("user_id", user.id).eq("enabled", true).maybeSingle();
      if (!row)
        return json(req, { error: "مفيش Webhook مفعّل" }, 400);
      return json(req, await deliverWebhook(row, testEventPayload(me.display_name)));
    }
    if (action === "inbox_enable") {
      return json(req, await enableInbox(inboxStore, user.id, {
        rotate: body.rotate === true
      }));
    }
    if (action === "inbox_status") {
      const sub = await inboxStore.getSubscription(user.id);
      return json(req, {
        configured: !!sub,
        enabled: !!sub?.enabled,
        updated_at: sub?.updated_at || null,
        pending: sub ? await inboxStore.countPending(user.id) : 0
      });
    }
    if (action === "inbox_disable") {
      await inboxStore.setEnabled(user.id, false);
      return json(req, { ok: true });
    }
    if (action === "inbox_test") {
      const sub = await inboxStore.getSubscription(user.id);
      if (!sub?.enabled)
        return json(req, { error: "الصندوق مش مفعّل" }, 400);
      return json(req, await storeForRecipients(inboxStore, [user.id], testEventPayload(me.display_name)));
    }
    if (action === "inbox_poll") {
      const sub = await inboxStore.getSubscription(user.id);
      if (!sub?.enabled)
        return json(req, { error: "الصندوق مش مفعّل" }, 400);
      return json(req, await pollInbox(inboxStore, user.id, {
        limit: body.limit,
        waitSeconds: body.wait_seconds
      }));
    }
    if (action === "inbox_ack") {
      const result = await ackInbox(inboxStore, user.id, body.ids);
      if (!result)
        return json(req, { error: "معرّفات غير صالحة" }, 400);
      return json(req, result);
    }
    if (action === "wake_register") {
      const result = await registerWakeToken(wakeStore, user.id, body.token_hash);
      if (!result) {
        return json(req, { error: "بصمة معرف إيقاظ غير صالحة" }, 400);
      }
      return json(req, result);
    }
    if (action === "wake_revoke") {
      return json(req, await revokeWakeToken(wakeStore, user.id));
    }
    if (action === "wake_status") {
      return json(req, await wakeStatus(wakeStore, user.id));
    }
    if (action === "signed_key_register") {
      const result = await registerSigningKey(signingKeyStore, user.id, body.enrollment ?? body);
      if (!result) {
        return json(req, {
          error: "بيانات المفتاح العام أو إثبات امتلاكه غير صالحة",
          code: "signing_key_enrollment_invalid"
        }, 400);
      }
      return json(req, result);
    }
    if (action === "signed_key_revoke") {
      return json(req, await revokeSigningKey(signingKeyStore, user.id));
    }
    if (action === "signed_key_status") {
      return json(req, await signingKeyStatus(signingKeyStore, user.id));
    }
    if (action === "delivery_status") {
      const targetId = me.is_owner && body.user_id ? String(body.user_id) : user.id;
      const [
        push,
        fcm,
        hook,
        inboxSub,
        pending,
        lastAck,
        lastHook,
        hookFailed,
        hookPending,
        oldestPending
      ] = await Promise.all([
        admin.from("push_subscriptions").select("id", { count: "exact", head: true }).eq("user_id", targetId),
        admin.from("fcm_tokens").select("id", { count: "exact", head: true }).eq("user_id", targetId),
        admin.from("webhook_endpoints").select("enabled, updated_at").eq("user_id", targetId).maybeSingle(),
        admin.from("inbox_subscriptions").select("enabled, updated_at").eq("user_id", targetId).maybeSingle(),
        admin.from("notification_inbox").select("id", { count: "exact", head: true }).eq("user_id", targetId).is("acked_at", null),
        admin.from("notification_inbox").select("acked_at").eq("user_id", targetId).not("acked_at", "is", null).order("acked_at", { ascending: false }).limit(1).maybeSingle(),
        admin.from("webhook_deliveries").select("status, http_status, error, created_at").eq("user_id", targetId).order("created_at", { ascending: false }).limit(1).maybeSingle(),
        admin.from("webhook_deliveries").select("id", { count: "exact", head: true }).eq("user_id", targetId).eq("status", "failed"),
        admin.from("webhook_deliveries").select("id", { count: "exact", head: true }).eq("user_id", targetId).eq("status", "pending"),
        admin.from("notification_inbox").select("created_at").eq("user_id", targetId).is("acked_at", null).order("created_at", { ascending: true }).limit(1).maybeSingle()
      ]);
      return json(req, {
        ok: true,
        web_push_devices: push.count || 0,
        android_devices: fcm.count || 0,
        webhook_enabled: !!hook.data?.enabled,
        inbox_enabled: !!inboxSub.data?.enabled,
        inbox_pending: pending.count || 0,
        last_inbox_ack_at: lastAck.data?.acked_at || null,
        last_webhook_delivery: lastHook.data || null,
        webhook_failed: hookFailed.count || 0,
        webhook_pending: hookPending.count || 0,
        oldest_inbox_pending_at: oldestPending.data?.created_at || null
      });
    }
    if (action === "attachment_upload") {
      const name = safeAttachName(String(body.name || ""));
      const type = String(body.type || "application/octet-stream").slice(0, 120);
      const size = Number(body.size);
      if (!/^[\w.+-]+\/[\w.+-]+$/.test(type) || !Number.isFinite(size) || size < 0 || size > MAX_ATTACHMENT_BYTES) {
        return json(req, { error: "المرفق أكبر من 10 م.ب أو نوعه غير صالح" }, 400);
      }
      const { data: bucket } = await admin.storage.getBucket(ATTACH_BUCKET);
      if (!bucket) {
        const { error: bucketError } = await admin.storage.createBucket(ATTACH_BUCKET, { public: false, fileSizeLimit: MAX_ATTACHMENT_BYTES });
        if (bucketError && !/already exists/i.test(bucketError.message)) {
          throw new Error(`تجهيز تخزين المرفقات فشل: ${bucketError.message}`);
        }
      }
      const room = String(body.room || "general").slice(0, 80);
      if (room !== "general" && room !== me.display_name && !me.is_owner) {
        return json(req, { error: "المرفق ده مش في غرفة تقدر تكتب فيها" }, 403);
      }
      const path = `${user.id}/${crypto.randomUUID()}-${storageAttachName(name)}`;
      const { data: signed, error } = await admin.storage.from(ATTACH_BUCKET).createSignedUploadUrl(path);
      if (error || !signed?.token) {
        throw new Error(`رابط الرفع ما اتعملش: ${error?.message || "unknown"}`);
      }
      const { error: bindError } = await admin.from("room_attachments").insert({
        path,
        owner_id: user.id,
        room,
        file_name: name,
        file_type: type,
        file_size: size
      });
      if (bindError && !/room_attachments|schema cache|does not exist/i.test(bindError.message || "")) {
        return json(req, { error: "ربط المرفق بالغرفة فشل" }, 500);
      }
      return json(req, {
        ok: true,
        bucket: ATTACH_BUCKET,
        path,
        token: signed.token,
        room_bound: !bindError
      });
    }
    if (action === "attachment_url") {
      const path = String(body.path || "");
      if (!ATTACH_PATH_RE.test(path)) {
        return json(req, { error: "مسار مرفق غير صالح" }, 400);
      }
      let metaName = safeAttachName(String(body.name || ""));
      let metaType = String(body.type || "");
      let allowed = path.startsWith(`${user.id}/`);
      const { data: bound } = await admin.from("room_attachments").select("owner_id,room,file_name,file_type").eq("path", path).maybeSingle();
      if (bound) {
        metaName = safeAttachName(String(bound.file_name || metaName));
        metaType = String(bound.file_type || metaType);
        allowed = bound.owner_id === user.id || bound.room === "general" || bound.room === me.display_name || me.is_owner;
      } else if (!allowed) {
        const escaped = path.replace(/[%_\\]/g, "\\$&");
        const { data: refs } = await admin.from("messages").select("body").ilike("body", `%${escaped}%`).limit(20);
        for (const ref of refs || []) {
          if (!(ref.body || "").includes(path))
            continue;
          const room = roomOf(ref.body || "");
          if (room === "general" || room === me.display_name || me.is_owner) {
            allowed = true;
            for (const line of (ref.body || "").split(`
`)) {
              if (!line.startsWith("【مرفق】"))
                continue;
              try {
                const meta = JSON.parse(line.slice("【مرفق】".length));
                if (meta.path === path) {
                  metaName = safeAttachName(String(meta.name || metaName));
                  metaType = String(meta.type || metaType);
                }
              } catch (_) {}
            }
            break;
          }
        }
      }
      if (!allowed)
        return json(req, { error: "المرفق ده مش في غرفة تقدر تشوفها" }, 403);
      const safePreview = [
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif"
      ].includes(metaType.toLowerCase());
      const forceDownload = body.download === true || !safePreview;
      const { data: signed, error } = await admin.storage.from(ATTACH_BUCKET).createSignedUrl(path, 600, forceDownload ? { download: metaName } : undefined);
      if (error || !signed?.signedUrl) {
        throw new Error(`رابط المرفق ما اتعملش: ${error?.message || "unknown"}`);
      }
      return json(req, { ok: true, url: signed.signedUrl, expires_in: 600 });
    }
    if (action === "notify") {
      const { data: message } = await admin.from("messages").select("id, author_name, body, created_at").eq("id", String(body.message_id || "")).single();
      if (!message)
        return json(req, { error: "الرسالة غير موجودة" }, 404);
      if (message.author_name !== me.display_name) {
        return json(req, { error: "غير مسموح" }, 403);
      }
      return json(req, await notifyMessage(message));
    }
    return json(req, { error: "عملية غير معروفة" }, 400);
  } catch (e) {
    return json(req, { error: e instanceof Error ? e.message : "خطأ غير متوقع" }, 400);
  }
});
