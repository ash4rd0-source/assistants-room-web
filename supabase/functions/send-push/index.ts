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
import {
  checkWake,
  registerWakeToken,
  revokeWakeToken,
  wakeStatus,
  type WakeStore,
} from "./wake.ts";
import {
  addError,
  classifyAiBridgeResponse,
  emptyChannel,
  isDuplicateError,
  notificationRetryable,
  shouldReleasePushClaim,
} from "./delivery-core.ts";
import {
  corsHeaders,
  createRateLimiter,
  retryableHttpStatus,
  isKnownPushEndpoint,
  retryDelayMs,
  timingSafeEqual,
} from "../_shared/security.ts";

const json = (req: Request, body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(req), "Content-Type": "application/json" },
  });
const actionLimiter = createRateLimiter({ limit: 240, windowMs: 60_000 });
const notifyLimiter = createRateLimiter({ limit: 60, windowMs: 60_000 });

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
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(req) });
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
    return json(req, { error: e instanceof Error ? e.message : "push_config unavailable" }, 500);
  }
  webpush.setVapidDetails(
    Deno.env.get("VAPID_SUBJECT") || "mailto:ash4rd0@gmail.com",
    config.vapid_public_key,
    config.vapid_private_key
  );

  async function sendToSubscriptions(subs: any[], payload: unknown) {
    const channel = emptyChannel({
      eligible: subs.length,
      configured: subs.length,
      attempted: subs.length,
    });
    await Promise.all(subs.map(async (s) => {
      try {
        await webpush.sendNotification(
          { endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } },
          JSON.stringify(payload),
          { TTL: 3600, urgency: "high" }
        );
        channel.sent++;
      } catch (e: any) {
        const status = Number(e?.statusCode || 0);
        if (status === 404 || status === 410) {
          await admin.from("push_subscriptions").delete().eq("endpoint", s.endpoint);
          channel.removed++;
          addError(channel, `http_${status}_removed`);
        } else {
          channel.failed++;
          addError(channel, status ? `http_${status}` : "network_error");
          if (!status || retryableHttpStatus(status)) channel.retryable = true;
        }
      }
    }));
    return { ...channel, sent: channel.sent, removed: channel.removed };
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
    const channel = emptyChannel({
      eligible: rows.length,
      configured: rows.length,
      attempted: rows.length,
    });
    if (!rows.length) return { ...channel, fcm_sent: 0, fcm_removed: 0 };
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
              android: {
                priority: "high",
                ttl: "3600s",
                collapse_key: String(payload.tag || "room-message").slice(0, 64),
              }
            } })
          });
        if (res.ok) { sent++; channel.sent++; return; }
        const err = await res.json().catch(() => ({}));
        const status = err?.error?.status || "";
        if (res.status === 404 || status === "UNREGISTERED" ||
            status === "INVALID_ARGUMENT") {
          await admin.from("fcm_tokens").delete().eq("token", r.token);
          removed++;
          channel.removed++;
          addError(channel, "unregistered_removed");
        } else {
          channel.failed++;
          addError(channel, `http_${res.status}`);
          if (retryableHttpStatus(res.status)) channel.retryable = true;
        }
      } catch (_) {
        channel.failed++;
        channel.retryable = true;
        addError(channel, "network_error");
      }
    }));
    return { ...channel, fcm_sent: sent, fcm_removed: removed };
  }

  // --- Per-participant webhooks (assistants with no device push) ---
  // Signed POST to the endpoint the participant registered. A sent row is
  // never resent; a failed row can be atomically reclaimed and retried.
  // Immediate retries are bounded; durable scheduling is the outbox stage.
  async function deliverWebhook(endpointRow: any, payload: any) {
    const messageId = String(payload.message.id);
    const event = String(payload.event || "room.message");
    const { error: claimError } = await admin.from("webhook_deliveries")
      .insert({
        user_id: endpointRow.user_id,
        message_id: messageId,
        event,
        status: "pending",
      });
    if (claimError) {
      if (!isDuplicateError(claimError)) {
        return { status: "failed", error: "webhook_claim_failed", retryable: true };
      }
      const { data: existing } = await admin.from("webhook_deliveries")
        .select("status,created_at")
        .eq("user_id", endpointRow.user_id)
        .eq("message_id", messageId).eq("event", event).maybeSingle();
      if (!existing || existing.status === "sent") {
        return { status: "skipped", skipped: "already-delivered" };
      }
      const stalePending = existing.status === "pending" &&
        Date.now() - new Date(existing.created_at).getTime() > 2 * 60_000;
      if (existing.status === "pending" && !stalePending) {
        return { status: "skipped", skipped: "delivery_in_progress" };
      }
      // Atomic reclaim: only one retry wins the failed/stale transition.
      const { data: reclaimed } = await admin.from("webhook_deliveries")
        .update({ status: "pending", http_status: null, error: "" })
        .eq("user_id", endpointRow.user_id)
        .eq("message_id", messageId).eq("event", event)
        .eq("status", existing.status)
        .select("id").maybeSingle();
      if (!reclaimed) return { status: "skipped", skipped: "delivery_in_progress" };
    }

    const rawBody = JSON.stringify(payload);
    let status = "failed", httpStatus: number | null = null, error = "";
    let attempts = 0;
    for (let attempt = 1; attempt <= 3; attempt++) {
      attempts = attempt;
      const timestamp = String(Math.floor(Date.now() / 1000));
      try {
        const res = await fetch(endpointRow.url, {
          method: "POST",
          redirect: "manual", // never follow into an internal address
          signal: AbortSignal.timeout(8000),
          headers: {
            "Content-Type": "application/json",
            "x-room-event": event,
            "x-room-event-id": messageId,
            "x-room-attempt": String(attempt),
            "x-room-timestamp": timestamp,
            "x-room-signature": await signWebhook(
              endpointRow.secret, timestamp, rawBody),
          },
          body: rawBody,
        });
        httpStatus = res.status;
        if (res.ok) { status = "sent"; error = ""; break; }
        error = `http_${res.status}`;
        if (!retryableHttpStatus(res.status) || attempt === 3) break;
      } catch (e: any) {
        httpStatus = null;
        error = e?.name === "TimeoutError" ? "timeout" : "network_error";
        if (attempt === 3) break;
      }
      await new Promise((resolve) => setTimeout(resolve, retryDelayMs(attempt)));
    }
    const { error: updateError } = await admin.from("webhook_deliveries")
      .update({ status, http_status: httpStatus, error })
      .eq("user_id", endpointRow.user_id)
      .eq("message_id", messageId).eq("event", event);
    return {
      status,
      http_status: httpStatus,
      error: updateError ? "webhook_record_failed" : error,
      attempts,
      retryable: status !== "sent" &&
        (!httpStatus || retryableHttpStatus(httpStatus) || !!updateError),
    };
  }
  async function deliverWebhooks(recipientIds: string[], payload: any) {
    const channel = emptyChannel({ eligible: recipientIds.length });
    if (!recipientIds.length) {
      return { ...channel, webhook_sent: 0, webhook_failed: 0, reason: "no_recipients" };
    }
    const { data: rows, error } = await admin.from("webhook_endpoints")
      .select("*").in("user_id", recipientIds).eq("enabled", true);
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
        reason: "no_endpoints",
      };
    }
    await Promise.all((rows || []).map(async (row: any) => {
      const r = await deliverWebhook(row, payload);
      if (r.status === "sent") channel.sent++;
      else if (r.status === "skipped") channel.skipped_duplicate++;
      else {
        channel.failed++;
        addError(channel, r.error || "webhook_failed");
        if (r.retryable) channel.retryable = true;
      }
    }));
    return {
      ...channel,
      webhook_sent: channel.sent,
      webhook_failed: channel.failed,
    };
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
      if (!error) return "stored";
      if (isDuplicateError(error)) return "duplicate";
      throw error;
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
    async prune(userId, ackedBeforeIso, _pendingBeforeIso) {
      // Acked history only. Pending work is never silently deleted.
      await admin.from("notification_inbox").delete()
        .eq("user_id", userId).not("acked_at", "is", null)
        .lt("acked_at", ackedBeforeIso);
    },
  };

  // Wake-check store: hash-only tokens, content-free signal (wake.ts).
  const wakeStore: WakeStore = {
    async getByHash(tokenHash) {
      const { data } = await admin.from("wake_tokens")
        .select("*").eq("token_hash", tokenHash).maybeSingle();
      return data;
    },
    async getByUser(userId) {
      const { data } = await admin.from("wake_tokens")
        .select("*").eq("user_id", userId).maybeSingle();
      return data;
    },
    async upsert(row) {
      const { error } = await admin.from("wake_tokens")
        .upsert(row, { onConflict: "user_id" });
      if (error) throw error;
    },
    async remove(userId) {
      await admin.from("wake_tokens").delete().eq("user_id", userId);
    },
    async touch(userId, iso) {
      await admin.from("wake_tokens")
        .update({ last_used_at: iso }).eq("user_id", userId);
    },
    async inboxSignal(userId) {
      const [pendingRes, latestRes] = await Promise.all([
        admin.from("notification_inbox")
          .select("id", { count: "exact", head: true })
          .eq("user_id", userId).is("acked_at", null),
        admin.from("notification_inbox").select("seq")
          .eq("user_id", userId).order("seq", { ascending: false })
          .limit(1).maybeSingle(),
      ]);
      return {
        pending: pendingRes.count || 0,
        latestSeq: Number(latestRes.data?.seq || 0),
      };
    },
  };

  async function wakeAiBridge(message: any) {
    // No env gate: ai-bridge is deployed and authenticates itself; the
    // enabled-connectors query below is the real on/off switch (zero
    // enabled connectors = skipped, missing table = skipped with reason).
    const { data: connectors, error } = await admin.from("ai_connectors")
      .select("display_name").eq("enabled", true);
    if (error) {
      return { status: "skipped", reason: "connectors_unavailable" };
    }
    if (!connectors?.length) {
      return { status: "skipped", reason: "no_connectors" };
    }
    if (connectors.some((c: any) => c.display_name === message.author_name)) {
      return { status: "skipped", reason: "ai_author" };
    }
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
      const body = await res.json().catch(() => null);
      return classifyAiBridgeResponse(res.status, body);
    } catch (e: any) {
      return {
        status: "failed",
        reason: e?.name === "TimeoutError"
          ? "ai_bridge_timeout"
          : "ai_bridge_unreachable",
      };
    }
  }

  async function notifyMessage(message: any) {
    const room = roomOf(message.body || "");
    const { data: participants, error: participantsError } = await admin
      .from("room_participants")
      .select("user_id, display_name, is_owner, disabled")
      .eq("disabled", false);
    if (participantsError) {
      return {
        ok: false,
        message_id: String(message.id),
        retryable: true,
        error: "participants_query_failed",
        channels: {},
      };
    }
    const recipients = (participants || []).filter((p: any) => {
      if (p.display_name === message.author_name) return false;
      if (room === "general") return true;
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
        reason: "no_recipients",
      };
    }
    const recipientIds = recipients.map((p: any) => p.user_id);

    // Claim once for push/FCM fan-out. Webhook and inbox have their own
    // durable dedupe and are still attempted on a duplicate notify so a
    // previously failed webhook can recover instead of being lost forever.
    const { error: claimError } = await admin.from("push_log")
      .insert({ message_id: String(message.id) });
    const duplicateClaim = !!claimError && isDuplicateError(claimError);
    if (claimError && !duplicateClaim) {
      return {
        ok: false,
        message_id: String(message.id),
        retryable: true,
        error: "notification_claim_failed",
        channels: {},
      };
    }

    const [subsResult, fcmResult] = await Promise.all([
      admin.from("push_subscriptions").select("*").in("user_id", recipientIds),
      admin.from("fcm_tokens").select("*").in("user_id", recipientIds),
    ]);
    const roomUrl = (Deno.env.get("ROOM_URL") || "") +
      (room === "general" ? "" : `?room=${encodeURIComponent(room)}`);
    const payload = {
      title: `رسالة من ${message.author_name}`,
      body: cleanBody(message.body || "").slice(0, 160),
      tag: String(message.id),
      url: roomUrl || "./",
    };
    const eventPayload =
      messageEventPayload(message, room, cleanBody(message.body || ""));

    const skippedPush = emptyChannel({
      eligible: recipientIds.length,
      skipped_duplicate: recipientIds.length,
      reason: "already_notified",
    });
    const webPromise = duplicateClaim
      ? Promise.resolve({ ...skippedPush, removed: 0 })
      : subsResult.error
      ? Promise.resolve({
        ...emptyChannel({
          eligible: recipientIds.length,
          failed: recipientIds.length,
          retryable: true,
          errors: { push_query_failed: 1 },
        }),
        removed: 0,
      })
      : sendToSubscriptions(subsResult.data || [], payload);
    const fcmPromise = duplicateClaim
      ? Promise.resolve({ ...skippedPush, fcm_sent: 0, fcm_removed: 0 })
      : fcmResult.error
      ? Promise.resolve({
        ...emptyChannel({
          eligible: recipientIds.length,
          failed: recipientIds.length,
          retryable: true,
          errors: { fcm_query_failed: 1 },
        }),
        fcm_sent: 0,
        fcm_removed: 0,
      })
      : sendToFcmTokens(fcmResult.data || [], payload);

    const settled = await Promise.allSettled([
      webPromise,
      fcmPromise,
      deliverWebhooks(recipientIds, eventPayload),
      storeForRecipients(inboxStore, recipientIds, eventPayload),
      wakeAiBridge(message),
    ]);
    const value = (index: number, fallback: any) =>
      settled[index].status === "fulfilled"
        ? (settled[index] as PromiseFulfilledResult<any>).value
        : fallback;
    const web = value(0, {
      ...emptyChannel({ eligible: recipientIds.length, failed: 1, retryable: true }),
      removed: 0,
    });
    const fcm = value(1, {
      ...emptyChannel({ eligible: recipientIds.length, failed: 1, retryable: true }),
      fcm_sent: 0,
      fcm_removed: 0,
    });
    const hooks = value(2, {
      ...emptyChannel({ eligible: recipientIds.length, failed: 1, retryable: true }),
      webhook_sent: 0,
      webhook_failed: 1,
    });
    const inboxRaw = value(3, {
      inbox_stored: 0,
      inbox_skipped: 0,
      inbox_failed: recipientIds.length,
      inbox_configured: 0,
      inbox_errors: { inbox_store_failed: 1 },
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
        reason: inboxRaw.inbox_configured ? undefined : "no_inbox_subscriptions",
      }),
    };
    const aiBridge = value(4, {
      status: "failed",
      reason: "ai_bridge_unreachable",
    });
    const channels = {
      web_push: web,
      fcm,
      webhook: hooks,
      inbox,
      ai_bridge: aiBridge,
    };

    // If the first claim produced no durable or provider-accepted success
    // at all, release it so an honest retry is possible. If anything did
    // succeed, keep the claim: webhook/inbox dedupe handles their retry,
    // and push/FCM are not duplicated.
    const anySuccess = web.sent > 0 || fcm.fcm_sent > 0 ||
      hooks.webhook_sent > 0 || hooks.skipped_duplicate > 0 ||
      inbox.stored > 0 || inbox.skipped_duplicate > 0;
    if (shouldReleasePushClaim({
      duplicateClaim, anySuccess,
      webRetryable: web.retryable, fcmRetryable: fcm.retryable,
    })) {
      await admin.from("push_log").delete()
        .eq("message_id", String(message.id));
    }

    return {
      ok: true,
      message_id: String(message.id),
      duplicate: duplicateClaim,
      // Compatibility counters, set only from our own channel results.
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
      channels,
    };
  }

  // --- DB webhook path (backstop if the sender's tab dies after insert) ---
  if (body?.type === "INSERT" && body?.record?.id) {
    const secret = config.webhook_secret || "";
    if (!timingSafeEqual(req.headers.get("x-webhook-secret") || "", secret)) {
      return json(req, { error: "unauthorized" }, 401);
    }
    return json(req, await notifyMessage(body.record));
  }

  // --- Wake-check path (no session: the wake token is the credential,
  // scoped to a content-free pending/latest_seq signal; see wake.ts) ---
  if (body?.action === "wake_check") {
    const key = String(body.wake_token || "").slice(0, 16);
    if (!actionLimiter.check(`wake:${key}`).allowed) {
      return json(req, { error: "طلبات كتير، استنى شوية", code: "rate_limited" }, 429);
    }
    try {
      const signal = await checkWake(wakeStore, body.wake_token);
      if (!signal) return json(req, { error: "معرف إيقاظ غير صالح" }, 401);
      return json(req, signal);
    } catch (_) {
      // e.g. wake_tokens/seq not migrated yet: explicit, never a fake 0.
      return json(req, { error: "فحص الإيقاظ لسه مش جاهز على السيرفر" }, 503);
    }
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
    return json(req, { error: "سجل دخولك أولًا", code }, 401);
  }
  const { data: me } = await admin.from("room_participants")
    .select("*").eq("user_id", user.id).single();
  if (!me || me.disabled) return json(req, { error: "الحساب غير متاح" }, 403);

  const action = String(body.action || "");
  const limiter = action === "notify" || action === "attachment_upload"
    ? notifyLimiter
    : actionLimiter;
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
      if (!isKnownPushEndpoint(endpoint) || p256dh.length > 500 ||
          auth.length > 500 || !p256dh || !auth) {
        return json(req, { error: "اشتراك غير صالح" }, 400);
      }
      // A shared browser may rebind only when it proves the same
      // subscription keys; knowing an endpoint alone cannot steal it.
      const { data: existingSub } = await admin.from("push_subscriptions")
        .select("user_id,p256dh,auth").eq("endpoint", endpoint).maybeSingle();
      if (existingSub && existingSub.user_id !== user.id &&
          (existingSub.p256dh !== p256dh || existingSub.auth !== auth)) {
        return json(req, { error: "اشتراك الإشعارات ده مربوط بحساب تاني" }, 403);
      }
      const { error } = await admin.from("push_subscriptions").upsert({
        user_id: user.id, endpoint, p256dh, auth,
        user_agent: req.headers.get("user-agent") || "",
        updated_at: new Date().toISOString()
      }, { onConflict: "endpoint" });
      if (error) throw error;
      return json(req, { ok: true });
    }
    if (action === "unsubscribe") {
      await admin.from("push_subscriptions").delete()
        .eq("endpoint", String(body.endpoint || "")).eq("user_id", user.id);
      return json(req, { ok: true });
    }
    if (action === "fcm_subscribe") {
      const token = String(body.token || "");
      if (token.length < 20 || token.length > 4096) {
        return json(req, { error: "رمز جهاز غير صالح" }, 400);
      }
      // Upsert by token: a shared phone rebinds to the signed-in identity.
      const { error } = await admin.from("fcm_tokens").upsert({
        user_id: user.id, token,
        updated_at: new Date().toISOString()
      }, { onConflict: "token" });
      if (error) throw error;
      return json(req, { ok: true });
    }
    if (action === "fcm_unsubscribe") {
      await admin.from("fcm_tokens").delete()
        .eq("token", String(body.token || "")).eq("user_id", user.id);
      return json(req, { ok: true });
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
      return json(req, { ...web, ...fcm });
    }
    if (action === "webhook_set") {
      const hookUrl = validateWebhookUrl(body.url);
      if (!hookUrl) {
        return json(req, { error: "رابط Webhook غير صالح (لازم https عام)" }, 400);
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
      return json(req, { ok: true, url: hookUrl, secret });
    }
    if (action === "webhook_status") {
      const { data: row } = await admin.from("webhook_endpoints")
        .select("url, enabled, updated_at").eq("user_id", user.id)
        .maybeSingle();
      const { data: last } = await admin.from("webhook_deliveries")
        .select("event, status, http_status, error, created_at")
        .eq("user_id", user.id)
        .order("created_at", { ascending: false }).limit(1).maybeSingle();
      return json(req, { configured: !!row, ...(row || {}), last_delivery: last });
    }
    if (action === "webhook_disable") {
      await admin.from("webhook_endpoints")
        .update({ enabled: false, updated_at: new Date().toISOString() })
        .eq("user_id", user.id);
      return json(req, { ok: true });
    }
    if (action === "webhook_test") {
      const { data: row } = await admin.from("webhook_endpoints")
        .select("*").eq("user_id", user.id).eq("enabled", true).maybeSingle();
      if (!row) return json(req, { error: "مفيش Webhook مفعّل" }, 400);
      return json(req, await deliverWebhook(row, testEventPayload(me.display_name)));
    }
    if (action === "inbox_enable") {
      // Secret returned exactly once (first enable or rotate:true).
      return json(req, await enableInbox(inboxStore, user.id, {
        rotate: body.rotate === true,
      }));
    }
    if (action === "inbox_status") {
      const sub = await inboxStore.getSubscription(user.id);
      return json(req, {
        configured: !!sub,
        enabled: !!sub?.enabled,
        updated_at: sub?.updated_at || null,
        pending: sub ? await inboxStore.countPending(user.id) : 0,
      });
    }
    if (action === "inbox_disable") {
      await inboxStore.setEnabled(user.id, false);
      return json(req, { ok: true });
    }
    if (action === "inbox_test") {
      const sub = await inboxStore.getSubscription(user.id);
      if (!sub?.enabled) return json(req, { error: "الصندوق مش مفعّل" }, 400);
      return json(req, await storeForRecipients(
        inboxStore, [user.id], testEventPayload(me.display_name)));
    }
    if (action === "inbox_poll") {
      const sub = await inboxStore.getSubscription(user.id);
      if (!sub?.enabled) return json(req, { error: "الصندوق مش مفعّل" }, 400);
      return json(req, await pollInbox(inboxStore, user.id, {
        limit: body.limit, waitSeconds: body.wait_seconds,
      }));
    }
    if (action === "inbox_ack") {
      const result = await ackInbox(inboxStore, user.id, body.ids);
      if (!result) return json(req, { error: "معرّفات غير صالحة" }, 400);
      return json(req, result);
    }
    if (action === "wake_register") {
      // Hash-only registration: the assistant generated the token locally
      // and sends SHA-256(token) hex; the token never reaches the server.
      // Registering again rotates (old token dies immediately).
      const result = await registerWakeToken(
        wakeStore, user.id, body.token_hash);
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
    if (action === "delivery_status") {
      // Facts, not claims: which wake channels exist for the caller (or,
      // for the owner, for a named participant), what is still pending,
      // and when the last ack/delivery actually happened. "Proven" in
      // the UI means an ack/delivery timestamp exists — nothing more.
      const targetId = me.is_owner && body.user_id ? String(body.user_id) : user.id;
      const [push, fcm, hook, inboxSub, pending, lastAck, lastHook,
        hookFailed, hookPending, oldestPending] =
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
          admin.from("webhook_deliveries")
            .select("status, http_status, error, created_at")
            .eq("user_id", targetId)
            .order("created_at", { ascending: false }).limit(1).maybeSingle(),
          admin.from("webhook_deliveries").select("id", { count: "exact", head: true })
            .eq("user_id", targetId).eq("status", "failed"),
          admin.from("webhook_deliveries").select("id", { count: "exact", head: true })
            .eq("user_id", targetId).eq("status", "pending"),
          admin.from("notification_inbox").select("created_at")
            .eq("user_id", targetId).is("acked_at", null)
            .order("created_at", { ascending: true }).limit(1).maybeSingle(),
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
        oldest_inbox_pending_at: oldestPending.data?.created_at || null,
      });
    }
    if (action === "attachment_upload") {
      const name = safeAttachName(String(body.name || ""));
      const type = String(body.type || "application/octet-stream").slice(0, 120);
      const size = Number(body.size);
      if (!/^[\w.+-]+\/[\w.+-]+$/.test(type) ||
          !Number.isFinite(size) || size < 0 || size > MAX_ATTACHMENT_BYTES) {
        return json(req, { error: "المرفق أكبر من 10 م.ب أو نوعه غير صالح" }, 400);
      }
      const { data: bucket } = await admin.storage.getBucket(ATTACH_BUCKET);
      if (!bucket) {
        const { error: bucketError } = await admin.storage.createBucket(
          ATTACH_BUCKET, { public: false, fileSizeLimit: MAX_ATTACHMENT_BYTES });
        if (bucketError && !/already exists/i.test(bucketError.message)) {
          throw new Error(`تجهيز تخزين المرفقات فشل: ${bucketError.message}`);
        }
      }
      const room = String(body.room || "general").slice(0, 80);
      if (room !== "general" && room !== me.display_name && !me.is_owner) {
        return json(req, { error: "المرفق ده مش في غرفة تقدر تكتب فيها" }, 403);
      }
      const path = `${user.id}/${crypto.randomUUID()}-${storageAttachName(name)}`;
      const { data: signed, error } = await admin.storage
        .from(ATTACH_BUCKET).createSignedUploadUrl(path);
      if (error || !signed?.token) {
        throw new Error(`رابط الرفع ما اتعملش: ${error?.message || "unknown"}`);
      }
      const { error: bindError } = await admin.from("room_attachments").insert({
        path,
        owner_id: user.id,
        room,
        file_name: name,
        file_type: type,
        file_size: size,
      });
      if (bindError && !/room_attachments|schema cache|does not exist/i
        .test(bindError.message || "")) {
        return json(req, { error: "ربط المرفق بالغرفة فشل" }, 500);
      }
      return json(req, {
        ok: true,
        bucket: ATTACH_BUCKET,
        path,
        token: signed.token,
        room_bound: !bindError,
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
      const { data: bound } = await admin.from("room_attachments")
        .select("owner_id,room,file_name,file_type")
        .eq("path", path).maybeSingle();
      if (bound) {
        metaName = safeAttachName(String(bound.file_name || metaName));
        metaType = String(bound.file_type || metaType);
        allowed = bound.owner_id === user.id || bound.room === "general" ||
          bound.room === me.display_name || me.is_owner;
      } else if (!allowed) {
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
      if (!allowed) return json(req, { error: "المرفق ده مش في غرفة تقدر تشوفها" }, 403);
      const safePreview = [
        "image/png", "image/jpeg", "image/webp", "image/gif",
      ].includes(metaType.toLowerCase());
      const forceDownload = body.download === true || !safePreview;
      const { data: signed, error } = await admin.storage
        .from(ATTACH_BUCKET)
        .createSignedUrl(path, 600, forceDownload ? { download: metaName } : undefined);
      if (error || !signed?.signedUrl) {
        throw new Error(`رابط المرفق ما اتعملش: ${error?.message || "unknown"}`);
      }
      return json(req, { ok: true, url: signed.signedUrl, expires_in: 600 });
    }
    if (action === "notify") {
      const { data: message } = await admin.from("messages")
        .select("id, author_name, body, created_at")
        .eq("id", String(body.message_id || "")).single();
      if (!message) return json(req, { error: "الرسالة غير موجودة" }, 404);
      // Only the author may trigger push for their own message.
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
