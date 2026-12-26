import { createClient } from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm";

const cfg = window.ROOM_CONFIG;
const supabase = createClient(cfg.supabaseUrl, cfg.supabasePublishableKey, {
  auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true }
});
const $ = (id) => document.getElementById(id);
const state = {
  user: null, me: null, assistants: [], messages: [], room: "general",
  unread: new Map(), seenNotifications: new Set(), presenceChannel: null
};
const roomPrefix = (room) => room === "general" ? "" : `【غرفة ${room}】 `;
const messageRoom = (body = "") => {
  const m = body.match(/^【غرفة ([^】]+)】\s*/);
  return m ? m[1] : "general";
};
const cleanBody = (body = "") => body.replace(/^【غرفة [^】]+】\s*/, "");
const rooms = () => ["general", ...state.assistants.map(a => a.name).filter(Boolean)];

function setStatus(text) { $("authStatus").textContent = text; }
function beep() {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator(); const gain = ctx.createGain();
    osc.frequency.value = 880; gain.gain.value = 0.06;
    osc.connect(gain).connect(ctx.destination); osc.start(); osc.stop(ctx.currentTime + 0.14);
  } catch (_) {}
}
function notify(message) {
  if (!message?.id || state.seenNotifications.has(message.id)) return;
  state.seenNotifications.add(message.id);
  if (message.author_name === state.me?.display_name) return;
  const room = messageRoom(message.body);
  if (room !== state.room || document.hidden) {
    state.unread.set(room, (state.unread.get(room) || 0) + 1);
    beep(); renderRooms(); updateTitle();
  }
  if ("Notification" in window && Notification.permission === "granted" && document.hidden) {
    const n = new Notification(`رسالة من ${message.author_name}`, {
      body: cleanBody(message.body).slice(0, 120), tag: message.id
    });
    n.onclick = () => { window.focus(); selectRoom(room); n.close(); };
  }
}
function updateTitle() {
  const total = [...state.unread.values()].reduce((a, b) => a + b, 0);
  document.title = total ? `(${total}) غرفة المساعدين` : "غرفة المساعدين";
}
function renderRooms() {
  $("rooms").replaceChildren(...rooms().map(room => {
    const b = document.createElement("button"); b.type = "button";
    b.className = room === state.room ? "active" : "";
    const label = document.createElement("span");
    label.textContent = room === "general" ? "الغرفة العامة" : `غرفة ${room}`;
    b.append(label);
    const count = state.unread.get(room) || 0;
    if (count) { const s = document.createElement("span"); s.className = "badge"; s.textContent = count; b.append(s); }
    b.onclick = () => selectRoom(room);
    return b;
  }));
}
function renderMessages() {
  const list = state.messages.filter(m => messageRoom(m.body) === state.room);
  $("messages").replaceChildren(...list.map(m => {
    const article = document.createElement("article");
    article.className = "msg" + (m.author_name === state.me.display_name ? " mine" : "");
    const small = document.createElement("small");
    small.textContent = `${m.author_name} · ${new Date(m.created_at).toLocaleString("ar-EG")}`;
    const p = document.createElement("p"); p.textContent = cleanBody(m.body);
    article.append(small, p); return article;
  }));
  $("messages").scrollTop = $("messages").scrollHeight;
}
function selectRoom(room) {
  state.room = room; state.unread.delete(room);
  $("roomTitle").textContent = room === "general" ? "الغرفة العامة" : `غرفة ${room}`;
  renderRooms(); renderMessages(); updateTitle();
}
async function loadData() {
  const [{ data: me, error: meError }, { data: assistants }, { data: messages }] = await Promise.all([
    supabase.from("room_participants").select("*").eq("user_id", state.user.id).single(),
    supabase.from("assistants").select("*").order("name"),
    supabase.from("messages").select("*").order("created_at", { ascending: true }).limit(500)
  ]);
  if (meError || !me) throw new Error("حسابك غير مربوط بهوية في الغرفة.");
  if (me.disabled) throw new Error("حسابك معطل. كلم أشرف.");
  state.me = me; state.assistants = assistants || []; state.messages = messages || [];
  state.messages.forEach(m => state.seenNotifications.add(m.id));
  $("identity").textContent = `أنت تكتب باسم ${me.display_name}`;
  $("adminToggle").hidden = !me.is_owner;
  renderRooms(); renderMessages();
}
function subscribe() {
  supabase.channel("room-messages")
    .on("postgres_changes", { event: "INSERT", schema: "public", table: "messages" }, ({ new: message }) => {
      if (!state.messages.some(m => m.id === message.id)) state.messages.push(message);
      notify(message); renderMessages();
    }).subscribe();

  state.presenceChannel = supabase.channel("room-presence", { config: { presence: { key: state.user.id } } });
  state.presenceChannel
    .on("presence", { event: "sync" }, () => {
      const people = Object.values(state.presenceChannel.presenceState()).flat();
      $("presence").replaceChildren(...people.map(p => {
        const li = document.createElement("li"); li.textContent = p.name; return li;
      }));
    })
    .on("broadcast", { event: "typing" }, ({ payload }) => {
      if (payload.room === state.room && payload.name !== state.me.display_name) {
        $("typing").textContent = `${payload.name} يكتب الآن…`;
        clearTimeout(window.__typingTimer);
        window.__typingTimer = setTimeout(() => $("typing").textContent = "", 1800);
      }
    })
    .subscribe(async (status) => {
      if (status === "SUBSCRIBED") await state.presenceChannel.track({ name: state.me.display_name, at: Date.now() });
    });
}
async function showApp(session) {
  state.user = session.user;
  await loadData();
  $("authView").hidden = true; $("appView").hidden = false;
  subscribe();
  if (state.me.is_owner) await loadAdmin();
}
async function claimInviteIfPresent() {
  const token = new URLSearchParams(location.search).get("invite");
  if (!token) return false;
  setStatus("بنفعّل دعوتك…");
  const { data, error } = await supabase.functions.invoke(cfg.adminFunction, {
    body: { action: "claim_invite", token, redirectTo: location.origin + location.pathname }
  });
  if (error || !data?.action_link) { setStatus("رابط الدعوة غير صالح أو منتهي أو مستخدم."); return true; }
  location.replace(data.action_link);
  return true;
}
async function adminCall(action, payload = {}) {
  const { data, error } = await supabase.functions.invoke(cfg.adminFunction, { body: { action, ...payload } });
  if (error) throw error;
  if (data?.error) throw new Error(data.error);
  return data;
}
async function loadAdmin() {
  try {
    const { participants = [] } = await adminCall("list");
    $("adminList").replaceChildren(...participants.map(p => {
      const row = document.createElement("div"); row.className = "admin-item";
      const label = document.createElement("span");
      label.textContent = `${p.display_name} · ${p.role || (p.is_owner ? "owner" : "assistant")} · ${p.disabled ? "معطل" : "نشط"}`;
      row.append(label);
      for (const [text, action] of [["دعوة جديدة", "invite"], ["إلغاء الدعوة", "revoke_invite"], [p.disabled ? "تفعيل" : "تعطيل", p.disabled ? "enable" : "disable"]]) {
        const b = document.createElement("button"); b.type = "button"; b.textContent = text;
        b.onclick = async () => {
          const result = await adminCall(action, { user_id: p.user_id, redirectTo: location.origin + location.pathname });
          if (result.invite_url) $("inviteOut").textContent = result.invite_url;
          await loadAdmin();
        };
        row.append(b);
      }
      return row;
    }));
  } catch (e) { $("inviteOut").textContent = `لوحة الإدارة غير جاهزة بعد: ${e.message}`; }
}

$("magicForm").onsubmit = async (e) => {
  e.preventDefault();
  const { error } = await supabase.auth.signInWithOtp({
    email: $("magicEmail").value.trim(),
    options: { emailRedirectTo: location.origin + location.pathname, shouldCreateUser: false }
  });
  setStatus(error ? error.message : "اتبعت رابط الدخول على بريدك.");
};
$("passwordForm").onsubmit = async (e) => {
  e.preventDefault();
  const { error } = await supabase.auth.signInWithPassword({
    email: $("email").value.trim(), password: $("password").value
  });
  if (error) setStatus(error.message);
};
$("sendForm").onsubmit = async (e) => {
  e.preventDefault();
  const body = roomPrefix(state.room) + $("messageText").value.trim();
  const { error } = await supabase.from("messages").insert({
    author_name: state.me.display_name, assistant_id: state.me.assistant_id, body
  });
  if (error) alert(error.message); else $("messageText").value = "";
};
$("messageText").addEventListener("input", () => {
  state.presenceChannel?.send({ type: "broadcast", event: "typing", payload: { room: state.room, name: state.me.display_name } });
});
$("notifyBtn").onclick = async () => {
  if ("Notification" in window) await Notification.requestPermission();
  beep();
};
$("signOutBtn").onclick = () => supabase.auth.signOut();
$("adminToggle").onclick = () => { $("adminPanel").hidden = !$("adminPanel").hidden; };
$("addAssistantForm").onsubmit = async (e) => {
  e.preventDefault();
  try {
    const result = await adminCall("create_assistant", {
      name: $("newName").value.trim(), email: $("newEmail").value.trim(),
      role: $("newRole").value, redirectTo: location.origin + location.pathname
    });
    $("inviteOut").textContent = result.invite_url || "اتعمل المساعد.";
    await loadAdmin();
  } catch (err) { $("inviteOut").textContent = err.message; }
};

if (!(await claimInviteIfPresent())) {
  const { data } = await supabase.auth.getSession();
  if (data.session) showApp(data.session).catch(e => setStatus(e.message));
  supabase.auth.onAuthStateChange((_event, session) => {
    if (session && !state.user) showApp(session).catch(e => setStatus(e.message));
    if (!session) location.reload();
  });
}
