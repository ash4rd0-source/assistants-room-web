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

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-webhook-secret",
  "Access-Control-Allow-Methods": "POST, OPTIONS"
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

const roomOf = (body = "") => body.match(/^【غرفة ([^】]+)】\s*/)?.[1] ?? "general";
const cleanBody = (body = "") => body.replace(/^【غرفة [^】]+】\s*/, "");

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
    const { data: subs } = await admin.from("push_subscriptions")
      .select("*").in("user_id", recipients.map((p: any) => p.user_id));
    const roomUrl = (Deno.env.get("ROOM_URL") || "") +
      (room === "general" ? "" : `?room=${encodeURIComponent(room)}`);
    return sendToSubscriptions(subs || [], {
      title: `رسالة من ${message.author_name}`,
      body: cleanBody(message.body || "").slice(0, 160),
      tag: String(message.id),
      url: roomUrl || "./"
    });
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
  const { data: { user } } = await callerClient.auth.getUser();
  if (!user) return json({ error: "سجل دخولك أولًا" }, 401);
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
    if (action === "test") {
      const { data: subs } = await admin.from("push_subscriptions")
        .select("*").eq("user_id", user.id);
      return json(await sendToSubscriptions(subs || [], {
        title: "غرفة المساعدين",
        body: `تنبيه تجريبي يا ${me.display_name} ✓`,
        tag: `test-${Date.now()}`,
        url: Deno.env.get("ROOM_URL") || "./"
      }));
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
