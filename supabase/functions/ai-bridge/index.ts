// AI bridge: add ChatGPT / Gemini / Claude / any OpenAI-compatible AI to
// the room, and wake it server-side — this is the notification fix for
// API AIs: no polling, no manual pull, no public receiver needed. The
// server is the wake-up channel (same model Noor described: inbox is the
// base, push/webhook/hook wakes; here the bridge itself wakes the model).
//
// Paths:
//  - Internal {type:"message", record} + x-webhook-secret (same secret as
//    send-push, read from push_config): fan out to enabled connectors,
//    claim once per (connector, message), call provider, post the reply
//    as that assistant's own identity.
//  - Owner-only actions (Ashraf's JWT): connector_add / connector_list /
//    connector_set_enabled / connector_test / connector_delete.
//    The API key is accepted once, stored service-role-only in
//    ai_connectors, and NEVER returned by any action.
// Deploy with verify_jwt=false (internal path has no user JWT); every
// path authenticates itself below.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  buildKeyCheck, buildRequest, cleanBody, defaultSystemPrompt, isProvider,
  parseReply, PROVIDERS, roomOf, shouldReply, validateBaseUrl,
  type Provider, type TriggerMode,
} from "./providers.ts";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-webhook-secret",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status, headers: { ...cors, "Content-Type": "application/json" },
  });

const MAX_REPLIES_PER_HOUR = 30;
const CONTEXT_MESSAGES = 20;

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const url = Deno.env.get("SUPABASE_URL")!;
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const body = await req.json().catch(() => ({}));

  async function webhookSecret(): Promise<string> {
    const { data } = await admin.from("push_config")
      .select("webhook_secret").eq("id", 1).maybeSingle();
    return data?.webhook_secret || "";
  }

  // ---------- internal wake path ----------
  if (body?.type === "message" && body?.record?.id) {
    const secret = await webhookSecret();
    if (!secret || req.headers.get("x-webhook-secret") !== secret) {
      return json({ error: "unauthorized" }, 401);
    }
    const message = body.record;
    const { data: connectors, error } = await admin.from("ai_connectors")
      .select("*").eq("enabled", true);
    if (error) return json({ error: `ai_connectors: ${error.message}` }, 500);
    if (!connectors?.length) return json({ ai_replies: 0, note: "no connectors" });

    const aiNames = connectors.map((c: any) => c.display_name);
    const room = roomOf(message.body || "");
    let replies = 0;
    const results: any[] = [];
    for (const c of connectors) {
      if (!shouldReply({
        assistantName: c.display_name,
        authorName: message.author_name,
        body: message.body || "",
        triggerMode: (c.trigger_mode || "mention") as TriggerMode,
        aiAuthorNames: aiNames,
      })) continue;

      // Claim once: client notify + DB webhook may both fire.
      const { error: claimError } = await admin.from("ai_reply_log").insert({
        connector_id: c.id, message_id: String(message.id), status: "pending",
      });
      if (claimError) { results.push({ name: c.display_name, skipped: "already-claimed" }); continue; }

      const finish = async (status: string, errorText = "") => {
        await admin.from("ai_reply_log")
          .update({ status, error: errorText.slice(0, 300) })
          .eq("connector_id", c.id).eq("message_id", String(message.id));
        await admin.from("ai_connectors").update({
          last_status: status, last_error: errorText.slice(0, 300),
          ...(status === "sent" ? { last_reply_at: new Date().toISOString() } : {}),
          updated_at: new Date().toISOString(),
        }).eq("id", c.id);
      };

      // Rate limit per connector (owner's API bill protection).
      const hourAgo = new Date(Date.now() - 3600e3).toISOString();
      const { count } = await admin.from("ai_reply_log")
        .select("id", { count: "exact", head: true })
        .eq("connector_id", c.id).eq("status", "sent").gte("created_at", hourAgo);
      if ((count || 0) >= MAX_REPLIES_PER_HOUR) {
        await finish("failed", "rate_limited_hour");
        results.push({ name: c.display_name, status: "rate_limited" });
        continue;
      }

      try {
        // Context: last messages of the same room, oldest first.
        const { data: recent } = await admin.from("messages")
          .select("author_name, body, created_at")
          .order("created_at", { ascending: false }).limit(120);
        const sameRoom = (recent || [])
          .filter((m: any) => roomOf(m.body || "") === room)
          .slice(0, CONTEXT_MESSAGES).reverse();
        const turns = sameRoom.map((m: any) => ({
          role: m.author_name === c.display_name ? "assistant" as const : "user" as const,
          content: m.author_name === c.display_name
            ? cleanBody(m.body || "")
            : `${m.author_name}: ${cleanBody(m.body || "")}`,
        }));
        if (!turns.length) turns.push({
          role: "user" as const,
          content: `${message.author_name}: ${cleanBody(message.body || "")}`,
        });

        const provider = c.provider as Provider;
        const built = buildRequest({
          provider,
          model: c.model || PROVIDERS[provider].defaultModel,
          apiKey: c.api_key,
          baseUrl: c.base_url,
          system: c.system_prompt || defaultSystemPrompt(c.display_name),
          turns,
        });
        const res = await fetch(built.url, {
          method: "POST", headers: built.headers,
          body: JSON.stringify(built.body),
          signal: AbortSignal.timeout(60000),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          await finish("failed", `provider_http_${res.status}`);
          results.push({ name: c.display_name, status: "failed", http: res.status });
          continue;
        }
        const text = parseReply(provider, data).slice(0, 8000);
        if (!text) {
          await finish("failed", "empty_reply");
          results.push({ name: c.display_name, status: "empty" });
          continue;
        }
        const prefix = room === "general" ? "" : `【غرفة ${room}】`;
        const { data: inserted, error: insertError } = await admin
          .from("messages").insert({
            author_name: c.display_name,
            assistant_id: c.assistant_id,
            body: prefix + text,
          }).select("id, author_name, body, created_at").single();
        if (insertError) {
          await finish("failed", `insert: ${insertError.message}`);
          results.push({ name: c.display_name, status: "insert_failed" });
          continue;
        }
        await finish("sent");
        replies++;
        results.push({ name: c.display_name, status: "sent" });
        // Notify humans/other channels about the AI reply (fire-and-forget;
        // send-push dedupes, and its ai fan-out ignores AI authors).
        fetch(`${url}/functions/v1/send-push`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-webhook-secret": secret,
          },
          body: JSON.stringify({ type: "INSERT", record: inserted }),
        }).catch(() => {});
      } catch (e: any) {
        await finish("failed", e?.name === "TimeoutError" ? "provider_timeout" : "network_error");
        results.push({ name: c.display_name, status: "failed" });
      }
    }
    return json({ ai_replies: replies, results });
  }

  // ---------- owner-only management ----------
  const authHeader = req.headers.get("Authorization") || "";
  const callerClient = createClient(url, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers: { Authorization: authHeader } },
  });
  const { data: { user } } = await callerClient.auth.getUser();
  if (!user) return json({ error: "سجل دخولك أولًا" }, 401);
  const { data: me } = await admin.from("room_participants")
    .select("*").eq("user_id", user.id).maybeSingle();
  if (!me || me.disabled || !me.is_owner) {
    return json({ error: "إضافة الذكاء الاصطناعي لأشرف بس" }, 403);
  }

  const action = String(body.action || "");
  const publicRow = (c: any) => ({
    id: c.id, display_name: c.display_name, provider: c.provider,
    model: c.model, base_url: c.base_url, trigger_mode: c.trigger_mode,
    enabled: c.enabled, last_status: c.last_status, last_error: c.last_error,
    last_reply_at: c.last_reply_at, created_at: c.created_at,
    // api_key is deliberately never included.
  });

  try {
    if (action === "connector_list") {
      const { data, error } = await admin.from("ai_connectors")
        .select("*").order("created_at");
      if (error) throw error;
      return json({ ok: true, connectors: (data || []).map(publicRow) });
    }

    if (action === "connector_add") {
      const name = String(body.display_name || "").trim().slice(0, 40);
      const provider = body.provider;
      const apiKey = String(body.api_key || "").trim();
      const triggerMode = ["mention", "room", "all"].includes(body.trigger_mode)
        ? body.trigger_mode : "mention";
      if (!name) return json({ error: "اسم الذكاء مطلوب" }, 400);
      if (!isProvider(provider)) return json({ error: "نوع ذكاء غير معروف" }, 400);
      if (apiKey.length < 10) return json({ error: "مفتاح الـAPI ناقص" }, 400);
      const model = String(body.model || "").trim() ||
        PROVIDERS[provider as Provider].defaultModel;
      if (!model) return json({ error: "اسم الموديل مطلوب للنوع ده" }, 400);
      let baseUrl: string | null = null;
      if (provider === "openai_compatible") {
        baseUrl = validateBaseUrl(body.base_url);
        if (!baseUrl) return json({ error: "رابط الأساس لازم https عام" }, 400);
      }
      const { data: existing } = await admin.from("room_participants")
        .select("*").ilike("display_name", name).maybeSingle();
      if (existing) {
        return json({ error: "الاسم موجود في الغرفة أصلًا", participant: existing }, 409);
      }
      // Identity first, same lock as humans: assistants row + auth user +
      // participant row, so replies post only under this AI's own name.
      const { data: assistant, error: aErr } = await admin.from("assistants")
        .insert({ name, role: PROVIDERS[provider as Provider].label, is_online: true })
        .select("*").single();
      if (aErr) throw aErr;
      const { data: created, error: cErr } = await admin.auth.admin.createUser({
        email: `room-ai+${crypto.randomUUID()}@example.invalid`,
        email_confirm: true, user_metadata: { display_name: name },
      });
      if (cErr) throw cErr;
      const { error: pErr } = await admin.from("room_participants").insert({
        user_id: created.user.id, display_name: name,
        assistant_id: assistant.id, role: "assistant",
        is_owner: false, disabled: false,
      });
      if (pErr) throw pErr;
      const { data: connector, error: kErr } = await admin.from("ai_connectors")
        .insert({
          user_id: created.user.id, assistant_id: assistant.id,
          display_name: name, provider, model, base_url: baseUrl,
          api_key: apiKey, trigger_mode: triggerMode,
          system_prompt: String(body.system_prompt || "").trim().slice(0, 2000) || null,
          enabled: true, created_by: user.id,
        }).select("*").single();
      if (kErr) throw kErr;
      // Optional personal photo (direct https URL) — same rule as humans.
      const photo = String(body.photo_url || "").trim();
      if (/^https:\/\//.test(photo) && photo.length <= 2000) {
        await admin.from("assistant_avatars").upsert({
          user_id: created.user.id, display_name: name, avatar_data: photo,
        }, { onConflict: "user_id" }).then(() => {}, () => {});
      }
      await admin.from("admin_audit_log").insert({
        actor_id: user.id, action: "ai_connector_add",
        target_id: created.user.id, result: "ok",
      }).then(() => {}, () => {});
      return json({ ok: true, connector: publicRow(connector) });
    }

    if (action === "connector_set_enabled" || action === "connector_delete" ||
        action === "connector_test") {
      const id = String(body.id || "");
      const { data: c } = await admin.from("ai_connectors")
        .select("*").eq("id", id).maybeSingle();
      if (!c) return json({ error: "الذكاء مش موجود" }, 404);
      if (action === "connector_set_enabled") {
        const { data, error } = await admin.from("ai_connectors")
          .update({ enabled: body.enabled === true, updated_at: new Date().toISOString() })
          .eq("id", id).select("*").single();
        if (error) throw error;
        return json({ ok: true, connector: publicRow(data) });
      }
      if (action === "connector_delete") {
        // Connector + participant disabled; message history stays.
        await admin.from("ai_connectors").delete().eq("id", id);
        await admin.from("room_participants")
          .update({ disabled: true }).eq("user_id", c.user_id);
        return json({ ok: true });
      }
      const check = buildKeyCheck({
        provider: c.provider as Provider, apiKey: c.api_key, baseUrl: c.base_url,
      });
      const res = await fetch(check.url, {
        headers: check.headers, signal: AbortSignal.timeout(15000),
      }).catch(() => null);
      const ok = !!res?.ok;
      await admin.from("ai_connectors").update({
        last_status: ok ? "key_ok" : "key_failed",
        last_error: ok ? "" : `key_check_http_${res?.status || 0}`,
        updated_at: new Date().toISOString(),
      }).eq("id", id);
      return json({ ok, http_status: res?.status || 0 });
    }

    return json({ error: "عملية غير معروفة" }, 400);
  } catch (e) {
    return json({ error: e instanceof Error ? e.message : "خطأ غير متوقع" }, 400);
  }
});
