// Deployed exactly from GitHub via Supabase GitHub integration.
// Web Push for Assistants Room.
// Deploy with verify_jwt=false: the DB webhook has no user JWT, so this
// function authenticates each path itself:
//   - subscribe / unsubscribe / test / notify : caller's Supabase JWT,
//     identity forced from room_participants (never from the request body).
//   - webhook {type:"INSERT", record}          : x-webhook-secret header
//     must equal PUSH_WEBHOOK_SECRET.
// VAPID keys self-provision on first run into public.push_config
// (service_role only, RLS with no anon/authenticated policies), so no
// private key ever passes through chat, the frontend, or the repo.
// Clients fetch the public key via the authenticated "public_key" action.
// SUPABASE_URL / SUPABASE_ANON_KEY / SUPABASE_SERVICE_ROLE_KEY are automatic.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import webpush from "npm:web-push@3.6.7";
import {
  messageEventPayload,
  newWebhookSecret,
  signWebhook,
  testEventPayload,
  validateWebhookUrl,
} from "./webhook.ts";
import {
  ackInbox,
  enableInbox,
  pollInbox,
  storeForRecipients,
  type InboxStore,
} from "./inbox.ts";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-webhook-secret",
  "Access-Control-Allow-Methods": "POST, OPTIONS"
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

const roomOf = (body = "") => body.match(/^【غرفة ([^】]+)】\s*/)?.[1] ?? "general";
// Attachment marker lines carry storage metadata, never show them raw:
// notifications/inbox/webhooks/AI see "📎 name" instead of the path JSON.
const cleanBody = (body = "") => body
  .replace(/^【غرفة [^】]+】\s*/, "")
  .split("\n")
  .map((line) => {
    if (!line.startsWith("【مرفق】")) return line;
    try {
      const meta = JSON.parse(line.slice("【مرفق】".length));
      return `${String(meta.type || "").startsWith("image/") ? "🖼" : "📎"} ${String(meta.name || "مرفق").slice(0, 180)}`;
    } catch (_) { return "📎 مرفق"; }
  })
  .join("\n").trim();

// --- Attachments (images/files) in a private bucket ---
// The bucket is self-provisioned by this function (service role), like
// push_config: no public URL ever exists. Uploads go through a signed
// upload URL bound to "<user_id>/<uuid>-<name>"; downloads/previews get
// a 10-minute signed URL only after checking the requester may see the
// room of a message that references the path (or is the uploader).
const ATTACH_BUCKET = "room-attachments";
const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
const ATTACH_PATH_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[A-Za-z0-9._-]{1,120}$/i;
const safeAttachName = (name = "") =>
  String(name).split(/[\\/]/).pop()!.trim().slice(0, 180) || "file";
const storageAttachName = (name = "") =>
  safeAttachName(name).normalize("NFKD").replace(/[^\w.-]+/g, "-")
    .replace(/-+/g, "-").replace(/^[.-]+|[.-]+$/g, "").slice(-100) || "file";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const url = Deno.env.get("SUPABASE_URL")!;
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const body = await req.json().catch(() => ({}));

  async function getPushConfig() {
    const { data: existing, error } = await admin.from("push_config")
      .select("*").eq("id", 1).maybeSingle();
    if (error) throw new Error(`push_config: ${error.message}`);
    if (existing) return existing;
    const keys = webpush.generateVAPIDKeys();
    const row = {
      id: 1,
      vapid_public_key: keys.publicKey,
      vapid_private_key: keys.privateKey,
      webhook_secret: crypto.randomUUID() + crypto.randomUUID()
    };
    const { error: insertError } = await admin.from("push_config").insert(row);
    if (!insertError) return row;
    // Lost a race with a concurrent first run: use the stored row.
    const { data: stored } = await admin.from("push_config")
      .select("*").eq("id", 1).single();
    return stored;
  }
  let config: any;
  try {
    config = await getPushConfig();
  } catch (e) {
    return json({ error: e instanceof Error ? e.message : "push_config unavailable" }, 500);
  }
  webpush.setVapidDetails(
    Deno.env.get("VAPID_SUBJECT") || "mailto:ash4rd0@gmail.com",
    config.vapid_public_key,
    config.vapid_private_key
  );

  async function sendToSubscriptions(subs: any[], payload: unknown) {
    let sent = 0, removed = 0;
    await Promise.all(subs.map(async (s) => {
      try {
        await webpush.sendNotification(
          { endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } },
          JSON.stringify(payload),
          { TTL: 3600, urgency: "high" }
        );
        sent++;
      } catch (e: any) {
        if (e?.statusCode === 404 || e?.statusCode === 410) {
          await admin.from("push_subscriptions").delete().eq("endpoint", s.endpoint);
          removed++;
        }
      }
    }));
    return { sent, removed };
  }

  // --- Android (FCM) ---
  // The Firebase service-account JSON is uploaded once to the private
  // Storage bucket "private-config" as fcm-service-account.json; the first
  // send moves it into push_config (service_role only) and deletes the
  // storage object. Its contents never pass through chat or the frontend.
  async function getFcmServiceAccount() {
    if (config.fcm_service_account) return config.fcm_service_account;
    try {
      const { data: file, error } = await admin.storage
        .from("private-config").download("fcm-service-account.json");
      if (error || !file) return null;
      const sa = JSON.parse(await file.text());
      await admin.from("push_config")
        .update({ fcm_service_account: sa }).eq("id", 1);
      await admin.storage.from("private-config")
        .remove(["fcm-service-account.json"]);
      config.fcm_service_account = sa;
      return sa;
    } catch (_) {
      return null;
    }
  }
  const b64url = (bytes: Uint8Array) =>
    btoa(String.fromCharCode(...bytes)).replaceAll("+", "-")
      .replaceAll("/", "_").replaceAll("=", "");
  async function googleAccessToken(sa: any) {
    const now = Math.floor(Date.now() / 1000);
    const header = b64url(new TextEncoder().encode(
      JSON.stringify({ alg: "RS256", typ: "JWT" })));
    const claims = b64url(new TextEncoder().encode(JSON.stringify({
      iss: sa.client_email,
      scope: "https://www.googleapis.com/auth/firebase.messaging",
      aud: "https://oauth2.googleapis.com/token",
      iat: now, exp: now + 3600
    })));
    const pem = String(sa.private_key).replace(/-----[^-]+-----/g, "")
      .replace(/\s/g, "");
    const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      "pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false, ["sign"]);
    const signature = new Uint8Array(await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5", key,
      new TextEncoder().encode(`${header}.${claims}`)));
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
  async function sendToFcmTokens(rows: any[], payload: any) {
    if (!rows.length) return { fcm_sent: 0, fcm_removed: 0 };
    const sa = await getFcmServiceAccount();
    if (!sa) return { fcm_sent: 0, fcm_removed: 0, fcm: "not-configured" };
    const accessToken = await googleAccessToken(sa).catch(() => null);
    if (!accessToken) return { fcm_sent: 0, fcm_removed: 0, fcm: "auth-failed" };
    let sent = 0, removed = 0;
    await Promise.all(rows.map(async (r) => {
      try {
        const res = await fetch(
          `https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`,
          {
            method: "POST",
            headers: {
              "Authorization": `Bearer ${accessToken}`,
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
              android: { priority: "high", ttl: "3600s" }
            } })
          });
        if (res.ok) { sent++; return; }
        const err = await res.json().catch(() => ({}));
        const status = err?.error?.status || "";
        if (res.status === 404 || status === "UNREGISTERED" ||
            status === "INVALID_ARGUMENT") {
          await admin.from("fcm_tokens").delete().eq("token", r.token);
          removed++;
        }
      } catch (_) { /* one dead token must not block the rest */ }
    }));
    return { fcm_sent: sent, fcm_removed: removed };
  }

  // --- Per-participant webhooks (assistants with no device push) ---
  // Signed POST to the endpoint the participant registered; delivery is
  // claimed in webhook_deliveries first so double triggers send once.
  async function deliverWebhook(endpointRow: any, payload: any) {
    const messageId = String(payload.message.id);
    const { error: claimError } = await admin.from("webhook_deliveries")
      .insert({
        user_id: endpointRow.user_id,
        message_id: messageId,
        event: payload.event,
      });
    if (claimError) return { skipped: "already-delivered" };
    const rawBody = JSON.stringify(payload);
    const timestamp = String(Math.floor(Date.now() / 1000));
    let status = "failed", httpStatus: number | null = null, error = "";
    try {
      const res = await fetch(endpointRow.url, {
        method: "POST",
        redirect: "manual", // never follow into an internal address
        signal: AbortSignal.timeout(8000),
        headers: {
          "Content-Type": "application/json",
          "x-room-event": payload.event,
          "x-room-timestamp": timestamp,
          "x-room-signature": await signWebhook(
            endpointRow.secret, timestamp, rawBody),
        },
        body: rawBody,
      });
      httpStatus = res.status;
      if (res.ok) status = "sent";
      else error = `http_${res.status}`;
    } catch (e: any) {
      error = e?.name === "TimeoutError" ? "timeout" : "network_error";
    }
    await admin.from("webhook_deliveries")
      .update({ status, http_status: httpStatus, error })
      .eq("user_id", endpointRow.user_id)
      .eq("message_id", messageId).eq("event", payload.event);
    return { status, http_status: httpStatus, error };
  }
  async function deliverWebhooks(recipientIds: string[], payload: any) {
    if (!recipientIds.length) return { webhook_sent: 0, webhook_failed: 0 };
    const { data: rows } = await admin.from("webhook_endpoints")
      .select("*").in("user_id", recipientIds).eq("enabled", true);
    let sent = 0, failed = 0;
    await Promise.all((rows || []).map(async (row: any) => {
      const r = await deliverWebhook(row, payload);
      if (r.status === "sent") sent++;
      else if (r.status === "failed") failed++;
    }));
    return { webhook_sent: sent, webhook_failed: failed };
  }

  // --- Managed inbox (participants with no public HTTPS receiver) ---
  // Same signed payload as the webhook, stored server-side; the owner
  // polls outbound authenticated as themselves and acks by id.
  // Tables are service-role only, identity always from the caller's JWT.
  const inboxStore: InboxStore = {
    async getSubscription(userId) {
      const { data } = await admin.from("inbox_subscriptions")
        .select("*").eq("user_id", userId).maybeSingle();
      return data;
    },
    async listEnabledSubscriptions(userIds) {
      const { data } = await admin.from("inbox_subscriptions")
        .select("*").in("user_id", userIds).eq("enabled", true);
      return data || [];
    },
    async upsertSubscription(row) {
      const { error } = await admin.from("inbox_subscriptions").upsert({
        ...row, updated_at: new Date().toISOString(),
      }, { onConflict: "user_id" });
      if (error) throw error;
    },
    async setEnabled(userId, enabled) {
      const { error } = await admin.from("inbox_subscriptions")
        .update({ enabled, updated_at: new Date().toISOString() })
        .eq("user_id", userId);
      if (error) throw error;
    },
    async insertItem(row) {
      const { error } = await admin.from("notification_inbox").insert(row);
      return !error; // unique conflict = already stored, skip quietly
    },
    async listPending(userId, limit) {
      const { data, error } = await admin.from("notification_inbox")
        .select("*").eq("user_id", userId).is("acked_at", null)
        .order("created_at", { ascending: true }).limit(limit);
      if (error) throw error;
      return data || [];
    },
    async countPending(userId) {
      const { count } = await admin.from("notification_inbox")
        .select("id", { count: "exact", head: true })
        .eq("user_id", userId).is("acked_at", null);
      return count || 0;
    },
    async ackItems(userId, ids) {
      const { data, error } = await admin.from("notification_inbox")
        .update({ acked_at: new Date().toISOString() })
        .eq("user_id", userId).in("id", ids).is("acked_at", null)
        .select("id");
      if (error) throw error;
      return (data || []).length;
    },
    async prune(userId, ackedBeforeIso, pendingBeforeIso) {
      await admin.from("notification_inbox").delete()
        .eq("user_id", userId).not("acked_at", "is", null)
        .lt("acked_at", ackedBeforeIso);
      await admin.from("notification_inbox").delete()
        .eq("user_id", userId).is("acked_at", null)
        .lt("created_at", pendingBeforeIso);
    },
  };

  async function notifyMessage(message: any) {
    // Claim once: client invoke + DB webhook may both fire for one message.
    const { error: claimError } = await admin.from("push_log")
      .insert({ message_id: String(message.id) });
    if (claimError) return { skipped: "already-notified" };

    const room = roomOf(message.body || "");
    const { data: participants } = await admin.from("room_participants")
      .select("user_id, display_name, is_owner, disabled").eq("disabled", false);
    const recipients = (participants || []).filter((p: any) => {
      if (p.display_name === message.author_name) return false; // never the sender
      if (room === "general") return true;
      return p.display_name === room || p.is_owner; // private room: its owner + Ashraf
    });
    if (!recipients.length) return { sent: 0 };
    const recipientIds = recipients.map((p: any) => p.user_id);
    const { data: subs } = await admin.from("push_subscriptions")
      .select("*").in("user_id", recipientIds);
    const { data: fcmRows } = await admin.from("fcm_tokens")
      .select("*").in("user_id", recipientIds);
    const roomUrl = (Deno.env.get("ROOM_URL") || "") +
      (room === "general" ? "" : `?room=${encodeURIComponent(room)}`);
    const payload = {
      title: `رسالة من ${message.author_name}`,
      body: cleanBody(message.body || "").slice(0, 160),
      tag: String(message.id),
      url: roomUrl || "./"
    };
    const eventPayload =
      messageEventPayload(message, room, cleanBody(message.body || ""));
    const [web, fcm, hooks, inbox] = await Promise.all([
      sendToSubscriptions(subs || [], payload),
      sendToFcmTokens(fcmRows || [], payload),
      deliverWebhooks(recipientIds, eventPayload),
      storeForRecipients(inboxStore, recipientIds, eventPayload)
    ]);
    // Wake API AIs (ChatGPT/Gemini/…) server-side: the bridge claims once
    // per connector+message and ignores AI authors, so no reply loops.
    // Fail-soft: a missing ai_connectors table must never break push.
    let ai: any = {};
    try {
      const res = await fetch(`${url}/functions/v1/ai-bridge`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-webhook-secret": config.webhook_secret || "",
        },
        body: JSON.stringify({ type: "message", record: message }),
        signal: AbortSignal.timeout(90000),
      });
      ai = await res.json().catch(() => ({}));
    } catch (_) { ai = { ai_error: "bridge_unreachable" }; }
    return { ...web, ...fcm, ...hooks, ...inbox, ...ai };
  }

  // --- DB webhook path (backstop if the sender's tab dies after insert) ---
  if (body?.type === "INSERT" && body?.record?.id) {
    const secret = config.webhook_secret || "";
    if (!secret || req.headers.get("x-webhook-secret") !== secret) {
      return json({ error: "unauthorized" }, 401);
    }
    return json(await notifyMessage(body.record));
  }

  // --- Authenticated paths ---
  const authHeader = req.headers.get("Authorization") || "";
  const callerClient = createClient(url, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers: { Authorization: authHeader } }
  });
  const { data: { user }, error: authError } =
    await callerClient.auth.getUser();
  if (!user) {
    // Reason category only (no token material): distinguishes a missing
    // Authorization header from an expired/invalid session token, which
    // is what «سجل دخولك أولًا» while visibly signed in turned out to hide.
    const code = !authHeader
      ? "no_authorization_header"
      : /expired/i.test(authError?.message || "")
      ? "token_expired"
      : "invalid_token";
    return json({ error: "سجل دخولك أولًا", code }, 401);
  }
  const { data: me } = await admin.from("room_participants")
    .select("*").eq("user_id", user.id).single();
  if (!me || me.disabled) return json({ error: "الحساب غير متاح" }, 403);

  const action = String(body.action || "");
  try {
    if (action === "public_key") {
      return json({ vapid_public_key: config.vapid_public_key });
    }
    if (action === "subscribe") {
      const sub = body.subscription || {};
      const endpoint = String(sub.endpoint || "");
      const p256dh = String(sub.keys?.p256dh || "");
      const auth = String(sub.keys?.auth || "");
      if (!endpoint.startsWith("https://") || !p256dh || !auth) {
        return json({ error: "اشتراك غير صالح" }, 400);
      }
      // Upsert by endpoint with service role: a shared browser previously
      // used by someone else rebinds to the current signed-in identity.
      const { error } = await admin.from("push_subscriptions").upsert({
        user_id: user.id, endpoint, p256dh, auth,
        user_agent: req.headers.get("user-agent") || "",
        updated_at: new Date().toISOString()
      }, { onConflict: "endpoint" });
      if (error) throw error;
      return json({ ok: true });
    }
    if (action === "unsubscribe") {
      await admin.from("push_subscriptions").delete()
        .eq("endpoint", String(body.endpoint || "")).eq("user_id", user.id);
      return json({ ok: true });
    }
    if (action === "fcm_subscribe") {
      const token = String(body.token || "");
      if (token.length < 20) return json({ error: "رمز جهاز غير صالح" }, 400);
      // Upsert by token: a shared phone rebinds to the signed-in identity.
      const { error } = await admin.from("fcm_tokens").upsert({
        user_id: user.id, token,
        updated_at: new Date().toISOString()
      }, { onConflict: "token" });
      if (error) throw error;
      return json({ ok: true });
    }
    if (action === "fcm_unsubscribe") {
      await admin.from("fcm_tokens").delete()
        .eq("token", String(body.token || "")).eq("user_id", user.id);
      return json({ ok: true });
    }
    if (action === "test") {
      const { data: subs } = await admin.from("push_subscriptions")
        .select("*").eq("user_id", user.id);
      const { data: fcmRows } = await admin.from("fcm_tokens")
        .select("*").eq("user_id", user.id);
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
      return json({ ...web, ...fcm });
    }
    if (action === "webhook_set") {
      const hookUrl = validateWebhookUrl(body.url);
      if (!hookUrl) {
        return json({ error: "رابط Webhook غير صالح (لازم https عام)" }, 400);
      }
      const secret = newWebhookSecret();
      const { error } = await admin.from("webhook_endpoints").upsert({
        user_id: user.id, url: hookUrl, secret, enabled: true,
        updated_at: new Date().toISOString()
      }, { onConflict: "user_id" });
      if (error) throw error;
      // Secret returned exactly once, to its authenticated owner, so the
      // receiver can verify x-room-signature. Never stored client-side
      // by the room UI and never readable again from the server.
      return json({ ok: true, url: hookUrl, secret });
    }
    if (action === "webhook_status") {
      const { data: row } = await admin.from("webhook_endpoints")
        .select("url, enabled, updated_at").eq("user_id", user.id)
        .maybeSingle();
      const { data: last } = await admin.from("webhook_deliveries")
        .select("event, status, http_status, error, created_at")
        .eq("user_id", user.id)
        .order("created_at", { ascending: false }).limit(1).maybeSingle();
      return json({ configured: !!row, ...(row || {}), last_delivery: last });
    }
    if (action === "webhook_disable") {
      await admin.from("webhook_endpoints")
        .update({ enabled: false, updated_at: new Date().toISOString() })
        .eq("user_id", user.id);
      return json({ ok: true });
    }
    if (action === "webhook_test") {
      const { data: row } = await admin.from("webhook_endpoints")
        .select("*").eq("user_id", user.id).eq("enabled", true).maybeSingle();
      if (!row) return json({ error: "مفيش Webhook مفعّل" }, 400);
      return json(await deliverWebhook(row, testEventPayload(me.display_name)));
    }
    if (action === "inbox_enable") {
      // Secret returned exactly once (first enable or rotate:true).
      return json(await enableInbox(inboxStore, user.id, {
        rotate: body.rotate === true,
      }));
    }
    if (action === "inbox_status") {
      const sub = await inboxStore.getSubscription(user.id);
      return json({
        configured: !!sub,
        enabled: !!sub?.enabled,
        updated_at: sub?.updated_at || null,
        pending: sub ? await inboxStore.countPending(user.id) : 0,
      });
    }
    if (action === "inbox_disable") {
      await inboxStore.setEnabled(user.id, false);
      return json({ ok: true });
    }
    if (action === "inbox_test") {
      const sub = await inboxStore.getSubscription(user.id);
      if (!sub?.enabled) return json({ error: "الصندوق مش مفعّل" }, 400);
      return json(await storeForRecipients(
        inboxStore, [user.id], testEventPayload(me.display_name)));
    }
    if (action === "inbox_poll") {
      const sub = await inboxStore.getSubscription(user.id);
      if (!sub?.enabled) return json({ error: "الصندوق مش مفعّل" }, 400);
      return json(await pollInbox(inboxStore, user.id, {
        limit: body.limit, waitSeconds: body.wait_seconds,
      }));
    }
    if (action === "inbox_ack") {
      const result = await ackInbox(inboxStore, user.id, body.ids);
      if (!result) return json({ error: "معرّفات غير صالحة" }, 400);
      return json(result);
    }
    if (action === "delivery_status") {
      // Facts, not claims: which wake channels exist for the caller (or,
      // for the owner, for a named participant), what is still pending,
      // and when the last ack/delivery actually happened. "Proven" in
      // the UI means an ack/delivery timestamp exists — nothing more.
      const targetId = me.is_owner && body.user_id ? String(body.user_id) : user.id;
      const [push, fcm, hook, inboxSub, pending, lastAck, lastHook] =
        await Promise.all([
          admin.from("push_subscriptions").select("id", { count: "exact", head: true })
            .eq("user_id", targetId),
          admin.from("fcm_tokens").select("id", { count: "exact", head: true })
            .eq("user_id", targetId),
          admin.from("webhook_endpoints").select("enabled, updated_at")
            .eq("user_id", targetId).maybeSingle(),
          admin.from("inbox_subscriptions").select("enabled, updated_at")
            .eq("user_id", targetId).maybeSingle(),
          admin.from("notification_inbox").select("id", { count: "exact", head: true })
            .eq("user_id", targetId).is("acked_at", null),
          admin.from("notification_inbox").select("acked_at")
            .eq("user_id", targetId).not("acked_at", "is", null)
            .order("acked_at", { ascending: false }).limit(1).maybeSingle(),
          admin.from("webhook_deliveries").select("status, created_at")
            .eq("user_id", targetId)
            .order("created_at", { ascending: false }).limit(1).maybeSingle(),
        ]);
      return json({
        ok: true,
        web_push_devices: push.count || 0,
        android_devices: fcm.count || 0,
        webhook_enabled: !!hook.data?.enabled,
        inbox_enabled: !!inboxSub.data?.enabled,
        inbox_pending: pending.count || 0,
        last_inbox_ack_at: lastAck.data?.acked_at || null,
        last_webhook_delivery: lastHook.data || null,
      });
    }
    if (action === "attachment_upload") {
      const name = safeAttachName(String(body.name || ""));
      const type = String(body.type || "application/octet-stream").slice(0, 120);
      const size = Number(body.size);
      if (!/^[\w.+-]+\/[\w.+-]+$/.test(type) ||
          !Number.isFinite(size) || size < 0 || size > MAX_ATTACHMENT_BYTES) {
        return json({ error: "المرفق أكبر من 10 م.ب أو نوعه غير صالح" }, 400);
      }
      const { data: bucket } = await admin.storage.getBucket(ATTACH_BUCKET);
      if (!bucket) {
        const { error: bucketError } = await admin.storage.createBucket(
          ATTACH_BUCKET, { public: false, fileSizeLimit: MAX_ATTACHMENT_BYTES });
        if (bucketError && !/already exists/i.test(bucketError.message)) {
          throw new Error(`تجهيز تخزين المرفقات فشل: ${bucketError.message}`);
        }
      }
      const path = `${user.id}/${crypto.randomUUID()}-${storageAttachName(name)}`;
      const { data: signed, error } = await admin.storage
        .from(ATTACH_BUCKET).createSignedUploadUrl(path);
      if (error || !signed?.token) {
        throw new Error(`رابط الرفع ما اتعملش: ${error?.message || "unknown"}`);
      }
      return json({ ok: true, bucket: ATTACH_BUCKET, path, token: signed.token });
    }
    if (action === "attachment_url") {
      const path = String(body.path || "");
      if (!ATTACH_PATH_RE.test(path)) {
        return json({ error: "مسار مرفق غير صالح" }, 400);
      }
      let metaName = safeAttachName(String(body.name || ""));
      let metaType = String(body.type || "");
      let allowed = path.startsWith(`${user.id}/`);
      if (!allowed) {
        // Find a message referencing this exact path and apply room rules:
        // general = every participant; private = its assistant + owner.
        const escaped = path.replace(/[%_\\]/g, "\\$&");
        const { data: refs } = await admin.from("messages")
          .select("body").ilike("body", `%${escaped}%`).limit(20);
        for (const ref of refs || []) {
          if (!(ref.body || "").includes(path)) continue;
          const room = roomOf(ref.body || "");
          if (room === "general" || room === me.display_name || me.is_owner) {
            allowed = true;
            for (const line of (ref.body || "").split("\n")) {
              if (!line.startsWith("【مرفق】")) continue;
              try {
                const meta = JSON.parse(line.slice("【مرفق】".length));
                if (meta.path === path) {
                  metaName = safeAttachName(String(meta.name || metaName));
                  metaType = String(meta.type || metaType);
                }
              } catch (_) { /* ignore malformed marker */ }
            }
            break;
          }
        }
      }
      if (!allowed) return json({ error: "المرفق ده مش في غرفة تقدر تشوفها" }, 403);
      const forceDownload = body.download === true ||
        !metaType.startsWith("image/") || metaType === "image/svg+xml" ||
        metaType === "text/html";
      const { data: signed, error } = await admin.storage
        .from(ATTACH_BUCKET)
        .createSignedUrl(path, 600, forceDownload ? { download: metaName } : undefined);
      if (error || !signed?.signedUrl) {
        throw new Error(`رابط المرفق ما اتعملش: ${error?.message || "unknown"}`);
      }
      return json({ ok: true, url: signed.signedUrl, expires_in: 600 });
    }
    if (action === "notify") {
      const { data: message } = await admin.from("messages")
        .select("id, author_name, body, created_at")
        .eq("id", String(body.message_id || "")).single();
      if (!message) return json({ error: "الرسالة غير موجودة" }, 404);
      // Only the author may trigger push for their own message.
      if (message.author_name !== me.display_name) {
        return json({ error: "غير مسموح" }, 403);
      }
      return json(await notifyMessage(message));
    }
    return json({ error: "عملية غير معروفة" }, 400);
  } catch (e) {
    return json({ error: e instanceof Error ? e.message : "خطأ غير متوقع" }, 400);
  }
});
