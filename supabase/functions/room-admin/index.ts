// Sanadak room administration.
// Deploy with verify_jwt=false because claim_invite is unauthenticated;
// every other action verifies the owner's JWT and participant row itself.
//
// Invite security contract:
// - 256-bit random token, only its SHA-256 hash is stored.
// - 60-minute expiry, atomic one-time claim, revocable.
// - Claiming never resets a password and never returns a session object;
//   it returns only a Supabase magic action link for the invited account.
// - Redirects are allowlisted to the Sanadak site.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  cleanDisplayName,
  corsHeaders,
  createRateLimiter,
  escapeIlike,
  ROOM_BASE,
  safeRoomRedirect,
} from "../_shared/security.ts";

function envKey(names: string[]): string {
  for (const name of names) {
    const value = Deno.env.get(name);
    if (!value) continue;
    try {
      const parsed = JSON.parse(value);
      if (parsed && typeof parsed === "object") {
        return parsed.default || Object.values(parsed)[0] || "";
      }
    } catch {
      return value;
    }
  }
  return "";
}

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
const ANON = envKey([
  "SUPABASE_ANON_KEY",
  "SUPABASE_PUBLISHABLE_KEYS",
  "SUPABASE_PUBLISHABLE_KEY",
]);
const SERVICE = envKey([
  "SUPABASE_SERVICE_ROLE_KEY",
  "SUPABASE_SECRET_KEYS",
  "SUPABASE_SECRET_KEY",
]);
const admin = createClient(SUPABASE_URL, SERVICE, {
  auth: { persistSession: false, autoRefreshToken: false },
});
const claimLimiter = createRateLimiter({ limit: 10, windowMs: 10 * 60_000 });
const adminLimiter = createRateLimiter({ limit: 120, windowMs: 60_000 });

function json(req: Request, body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(req), "Content-Type": "application/json" },
  });
}

const encoder = new TextEncoder();
const hex = (buffer: ArrayBuffer) =>
  [...new Uint8Array(buffer)].map((x) => x.toString(16).padStart(2, "0"))
    .join("");
const sha256 = async (value: string) =>
  hex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));

function randomToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

async function audit(
  actor: string,
  action: string,
  target: string | null,
  result = "ok",
) {
  await admin.from("admin_audit_log").insert({
    actor_id: actor,
    action,
    target_id: target,
    result,
  }).then(() => {}, () => {});
}

async function makeInvite(userId: string, createdBy: string) {
  // A fresh invite supersedes older unused invites for the same person.
  await admin.from("room_invites")
    .update({ revoked_at: new Date().toISOString() })
    .eq("user_id", userId).is("used_at", null).is("revoked_at", null);

  const token = randomToken();
  const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString();
  const { data, error } = await admin.from("room_invites").insert({
    user_id: userId,
    token_hash: await sha256(token),
    expires_at: expiresAt,
    created_by: createdBy,
  }).select("id,expires_at").single();
  if (error) throw error;
  return {
    invite_id: data.id,
    invite_url: `${ROOM_BASE}?invite=${encodeURIComponent(token)}`,
    expires_at: data.expires_at,
  };
}

async function claimInvite(req: Request, body: any): Promise<Response> {
  const token = String(body.token || "").trim();
  if (!token || token.length > 200) {
    return json(req, { error: "رابط الدعوة ناقص", code: "invite_missing" }, 400);
  }
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    req.headers.get("cf-connecting-ip") || "unknown";
  const rate = claimLimiter.check(`${ip}:${await sha256(token)}`);
  if (!rate.allowed) {
    return json(req, {
      error: "محاولات كتير على رابط الدعوة، استنى شوية",
      code: "invite_rate_limited",
      retry_after_ms: rate.retryAfterMs,
    }, 429);
  }

  const tokenHash = await sha256(token);
  const { data: invite, error } = await admin.from("room_invites")
    .select("*").eq("token_hash", tokenHash).maybeSingle();
  if (error) return json(req, { error: "claim_lookup_failed" }, 500);
  if (!invite) {
    return json(req, { error: "رابط الدعوة غير صالح", code: "invite_not_found" }, 400);
  }
  if (invite.revoked_at) {
    return json(req, { error: "رابط الدعوة ملغي", code: "invite_revoked" }, 400);
  }
  if (new Date(invite.expires_at) <= new Date()) {
    return json(req, { error: "رابط الدعوة منتهي", code: "invite_expired" }, 400);
  }
  if (invite.used_at) {
    return json(req, { error: "رابط الدعوة مستخدم بالفعل", code: "invite_used" }, 400);
  }

  const { data: participant } = await admin.from("room_participants")
    .select("user_id,display_name,is_owner,disabled,role")
    .eq("user_id", invite.user_id).maybeSingle();
  if (!participant || participant.disabled) {
    return json(req, { error: "الحساب غير متاح", code: "account_unavailable" }, 403);
  }
  const { data: authUser, error: authError } =
    await admin.auth.admin.getUserById(invite.user_id);
  if (authError || !authUser?.user?.email) {
    return json(req, { error: "user_not_found" }, 404);
  }

  // Atomic claim: exactly one concurrent request can move used_at from
  // null. No grace window and no replay.
  const claimedAt = new Date().toISOString();
  const { data: claimed, error: claimError } = await admin.from("room_invites")
    .update({ used_at: claimedAt })
    .eq("id", invite.id).is("used_at", null).is("revoked_at", null)
    .gt("expires_at", claimedAt)
    .select("id").maybeSingle();
  if (claimError) return json(req, { error: "claim_failed" }, 500);
  if (!claimed) {
    return json(req, { error: "رابط الدعوة مستخدم بالفعل", code: "invite_used" }, 400);
  }

  const redirectTo = safeRoomRedirect(body.redirectTo);
  const { data: link, error: linkError } =
    await admin.auth.admin.generateLink({
      type: "magiclink",
      email: authUser.user.email,
      options: { redirectTo },
    });
  if (linkError || !link?.properties?.action_link) {
    // The invite was not delivered, so restore it for one honest retry.
    await admin.from("room_invites").update({ used_at: null })
      .eq("id", invite.id).eq("used_at", claimedAt);
    return json(req, { error: "action_link_failed" }, 500);
  }

  await audit(invite.user_id, "claim_invite", invite.user_id);
  return json(req, {
    ok: true,
    participant: {
      display_name: participant.display_name,
      role: participant.role,
    },
    action_link: link.properties.action_link,
  });
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders(req) });
  }
  if (req.method !== "POST") {
    return json(req, { error: "method_not_allowed" }, 405);
  }

  let body: any = {};
  try {
    body = await req.json();
  } catch {
    return json(req, { error: "invalid_json" }, 400);
  }
  const action = String(body.action || "").trim();

  try {
    if (action === "claim_invite") return await claimInvite(req, body);

    const jwt = (req.headers.get("authorization") || "")
      .replace(/^Bearer\s+/i, "").trim();
    if (!jwt) {
      return json(req, {
        error: "سجل الدخول أولا",
        code: "missing_authorization",
      }, 401);
    }
    const callerClient = createClient(SUPABASE_URL, ANON, {
      auth: { persistSession: false, autoRefreshToken: false },
      global: { headers: { Authorization: `Bearer ${jwt}` } },
    });
    const { data: userData, error: userError } =
      await callerClient.auth.getUser(jwt);
    if (userError || !userData?.user) {
      return json(req, {
        error: "الجلسة غير صالحة، سجل الدخول بحساب أشرف",
        code: "invalid_session",
      }, 401);
    }
    const user = userData.user;
    if (!adminLimiter.check(user.id).allowed) {
      return json(req, { error: "طلبات كتير، استنى شوية", code: "rate_limited" }, 429);
    }

    const { data: caller, error: callerError } = await admin
      .from("room_participants")
      .select("user_id,display_name,is_owner,disabled,role")
      .eq("user_id", user.id).maybeSingle();
    if (callerError) return json(req, { error: "caller_lookup_failed" }, 500);
    if (!caller || !caller.is_owner || caller.disabled) {
      return json(req, {
        error: "الإدارة لأشرف فقط. أنت مسجل بحساب آخر، اخرج وسجل بحساب أشرف",
        code: "not_owner",
        caller_name: caller?.display_name || null,
      }, 403);
    }

    if (action === "list") {
      const { data, error } = await admin.from("room_participants")
        .select("user_id,display_name,assistant_id,is_owner,disabled,role,created_at")
        .order("created_at");
      if (error) return json(req, { error: "participant_list_failed" }, 500);
      return json(req, { ok: true, participants: data });
    }

    if (["add", "add_assistant", "create", "create_assistant"].includes(action)) {
      const name = cleanDisplayName(body.display_name || body.name);
      const email = String(body.email || "").trim().toLowerCase().slice(0, 254);
      const role = ["assistant", "leader", "viewer"].includes(body.role)
        ? body.role
        : "assistant";
      if (!name) return json(req, { error: "الاسم مطلوب" }, 400);
      if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return json(req, { error: "البريد غير صالح" }, 400);
      }

      // Exact escaped match: % and _ in a name are data, never wildcards.
      const { data: existing, error: existingError } = await admin
        .from("room_participants").select("*")
        .ilike("display_name", escapeIlike(name)).maybeSingle();
      if (existingError) {
        return json(req, { error: "participant_lookup_failed" }, 500);
      }
      if (existing) {
        if (existing.disabled) {
          return json(req, {
            error: "المشارك موجود لكنه موقوف",
            participant: existing,
          }, 409);
        }
        const invite = await makeInvite(existing.user_id, user.id);
        await audit(user.id, "invite_existing", existing.user_id);
        return json(req, { ok: true, existing: true, participant: existing, ...invite });
      }

      let authUser: any = null;
      let createdAuthUser = false;
      if (email) {
        const { data: list } = await admin.auth.admin.listUsers({
          page: 1,
          perPage: 1000,
        });
        authUser = list?.users?.find(
          (candidate: any) => (candidate.email || "").toLowerCase() === email,
        ) || null;
      }
      if (!authUser) {
        const finalEmail = email || `room+${crypto.randomUUID()}@example.invalid`;
        const { data: created, error: createError } =
          await admin.auth.admin.createUser({
            email: finalEmail,
            email_confirm: true,
            user_metadata: { display_name: name },
          });
        if (createError || !created.user) {
          return json(req, { error: "create_user_failed" }, 500);
        }
        authUser = created.user;
        createdAuthUser = true;
      }

      // Every non-owner gets an assistants row: it is their private room
      // identity and satisfies the identity-lock participant invariant.
      const { data: assistant, error: assistantError } = await admin
        .from("assistants")
        .insert({ name, role, is_online: false })
        .select("*").single();
      if (assistantError) {
        if (createdAuthUser) await admin.auth.admin.deleteUser(authUser.id);
        return json(req, { error: "create_assistant_failed" }, 500);
      }

      const { data: participant, error: participantError } = await admin
        .from("room_participants").insert({
          user_id: authUser.id,
          display_name: name,
          assistant_id: assistant.id,
          role,
          is_owner: false,
          disabled: false,
        }).select("*").single();
      if (participantError) {
        await admin.from("assistants").delete().eq("id", assistant.id);
        if (createdAuthUser) await admin.auth.admin.deleteUser(authUser.id);
        return json(req, { error: "create_participant_failed" }, 500);
      }

      const invite = await makeInvite(authUser.id, user.id);
      await audit(user.id, "add", authUser.id);
      return json(req, { ok: true, participant, ...invite });
    }

    if (action === "invite") {
      const target = String(body.user_id || body.target_id || "");
      if (!target) return json(req, { error: "user_id مطلوب" }, 400);
      const { data: targetParticipant } = await admin
        .from("room_participants").select("user_id,disabled")
        .eq("user_id", target).maybeSingle();
      if (!targetParticipant || targetParticipant.disabled) {
        return json(req, { error: "الحساب غير متاح" }, 403);
      }
      const invite = await makeInvite(target, user.id);
      await audit(user.id, "invite", target);
      return json(req, { ok: true, ...invite });
    }

    if (action === "revoke_invite") {
      const inviteId = String(body.invite_id || body.id || "");
      const target = String(body.user_id || body.target_id || "");
      if (!inviteId && !target) {
        return json(req, { error: "invite_id أو user_id مطلوب" }, 400);
      }
      let query = admin.from("room_invites")
        .update({ revoked_at: new Date().toISOString() })
        .is("used_at", null).is("revoked_at", null);
      query = inviteId ? query.eq("id", inviteId) : query.eq("user_id", target);
      const { error } = await query;
      if (error) return json(req, { error: "revoke_invite_failed" }, 500);
      await audit(user.id, "revoke_invite", target || null);
      return json(req, { ok: true });
    }

    if (action === "disable" || action === "enable") {
      const target = String(body.user_id || body.target_id || "");
      if (!target) return json(req, { error: "user_id مطلوب" }, 400);
      if (target === user.id) {
        return json(req, { error: "مش هتعطل حسابك أنت" }, 400);
      }
      const { data: targetParticipant } = await admin
        .from("room_participants").select("user_id,is_owner")
        .eq("user_id", target).maybeSingle();
      if (!targetParticipant) return json(req, { error: "المشارك غير موجود" }, 404);
      if (targetParticipant.is_owner) {
        return json(req, { error: "حساب المالك ما يتعطلش من هنا" }, 400);
      }

      const disabled = action === "disable";
      const { data, error } = await admin.from("room_participants")
        .update({ disabled }).eq("user_id", target).select("*").single();
      if (error) return json(req, { error: "participant_update_failed" }, 500);

      if (disabled) {
        // Disabling must actually cut wake channels and pending invites.
        // Re-enabling does not silently resurrect secrets or subscriptions.
        const now = new Date().toISOString();
        await Promise.allSettled([
          admin.from("room_invites").update({ revoked_at: now })
            .eq("user_id", target).is("used_at", null).is("revoked_at", null),
          admin.from("push_subscriptions").delete().eq("user_id", target),
          admin.from("fcm_tokens").delete().eq("user_id", target),
          admin.from("webhook_endpoints").update({ enabled: false, updated_at: now })
            .eq("user_id", target),
          admin.from("inbox_subscriptions").update({ enabled: false, updated_at: now })
            .eq("user_id", target),
          admin.from("ai_connectors").update({ enabled: false, updated_at: now })
            .eq("user_id", target),
        ]);
      }
      await audit(user.id, action, target);
      return json(req, { ok: true, participant: data });
    }

    return json(req, { error: "unknown_action", action }, 400);
  } catch (error) {
    console.error("room-admin error", error instanceof Error ? error.message : error);
    return json(req, { error: "server_error" }, 500);
  }
});
