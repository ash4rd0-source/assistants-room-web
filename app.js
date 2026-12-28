import { createClient } from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm";
import { createNavStack } from "./nav-core.js";
import { JOB_STATUSES, STEP_STATUSES, ACCESS_LEVELS, PLAN_CHANGE, sortJobs, waitingJobs, isStale, canVerify, canEditJob, canChangePlan, dailySummary, summaryLine } from "./jobs-core.js";

const cfg = window.ROOM_CONFIG;
const supabase = createClient(cfg.supabaseUrl, cfg.supabasePublishableKey, {
  auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true }
});
const $ = (id) => document.getElementById(id);
const state = {
  user: null, me: null, assistants: [], messages: [], room: "general",
  unread: new Map(), seenNotifications: new Set(), subscribed: false, starting: false,
  jobs: [], jobSteps: [], jobUpdates: [], perms: [], participants: [], selectedJob: null, jobsReady: false
};
// الرجوع: شاشة شاشة جوه الغرفة (تاريخ المتصفح + مكدّس)، والخروج من الرئيسية بس.
const navStack = createNavStack({ view: "home" });
let applyingNav = false;
function navPush(entry) {
  if (applyingNav) return;
  if (navStack.push(entry)) { try { history.pushState({ roomNav: entry }, ""); } catch (_) {} }
}
function applyNav(entry) {
  applyingNav = true;
  try {
    if (entry.view === "chat") selectRoom(entry.room || "general");
    else {
      if (entry.view === "jobs") { state.selectedJob = entry.job || null; renderJobs(); }
      showView(entry.view);
    }
  } finally { applyingNav = false; }
}
// زرار رجوع أندرويد/المتصفح: true لو رجعنا شاشة جوه، false لو في الرئيسية
let suppressPop = false;
window.handleBack = () => {
  const prev = navStack.back();
  if (!prev) return false;
  applyNav(prev);
  // استهلك خطوة التاريخ المقابلة عشان رجوع المتصفح ما يرجعش شاشتين
  suppressPop = true;
  try { history.back(); } catch (_) { suppressPop = false; }
  return true;
};
window.addEventListener("popstate", () => {
  if (suppressPop) { suppressPop = false; return; }
  // رجوع المتصفح نفسه: لو لسه في شاشات جوه، ارجع شاشة بدل ما تطلع
  if (navStack.depth() > 1) {
    const prev = navStack.back();
    if (prev) applyNav(prev);
  }
});
try { history.replaceState({ roomNav: { view: "home" } }, ""); } catch (_) {}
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
  state.seenNotifications.add(message.id); if (state.seenNotifications.size > 300) state.seenNotifications.delete(state.seenNotifications.values().next().value);
  if (message.author_name === state.me?.display_name) return;
  const room = messageRoom(message.body);
  if (room !== state.room || document.hidden) {
    state.unread.set(room, (state.unread.get(room) || 0) + 1);
    beep(); renderRooms(); updateTitle();
  }
  if ("Notification" in window && Notification.permission === "granted") {
    const n = new Notification(`رسالة من ${message.author_name}`, {
      body: cleanBody(message.body).slice(0, 120), tag: message.id
    });
    n.onclick = () => { window.focus(); selectRoom(room); n.close(); };
  }
}
// --- Web Push (works even when the room tab/app is closed) ---
const pushSupported = () => "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
function urlBase64ToUint8Array(base64) {
  const padding = "=".repeat((4 - base64.length % 4) % 4);
  const raw = atob((base64 + padding).replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
async function pushCall(action, payload = {}) {
  // Send the session token explicitly, refreshing first when it is about
  // to expire: in embedded browsers the stored session can look signed-in
  // in the UI while its token is already dead, which the server reported
  // as «سجل دخولك أولًا».
  let { data: { session } } = await supabase.auth.getSession();
  if (session && session.expires_at * 1000 < Date.now() + 60000) {
    const refreshed = await supabase.auth.refreshSession();
    if (refreshed.data.session) session = refreshed.data.session;
  }
  if (!session) throw new Error("الجلسة مش موجودة — سجل دخولك من جديد");
  const { data, error } = await supabase.functions.invoke(cfg.pushFunction, {
    body: { action, ...payload },
    headers: { Authorization: `Bearer ${session.access_token}` }
  });
  if (error) {
    // Surface the server's own error message instead of the generic
    // "non-2xx status code" so failures are diagnosable from the screen.
    try {
      const detail = await error.context?.clone?.().json();
      if (detail?.error) throw new Error(detail.error);
    } catch (e) { if (e.message && !e.message.includes("non-2xx")) throw e; }
    throw error;
  }
  if (data?.error) throw new Error(data.error);
  return data;
}
function setNotifyState(text) { const el = $("notifyState"); if (el) el.textContent = text; }
// Android app bridge: the APK registers its FCM device token through here.
const androidPush = () => window.AndroidPush?.getToken ? window.AndroidPush : null;
async function syncFcmToken() {
  const bridge = androidPush();
  if (!bridge) return false;
  const token = bridge.getToken();
  if (!token) { setNotifyState("بنجهّز تنبيه التطبيق…"); return false; }
  await pushCall("fcm_subscribe", { token });
  setNotifyState("مفعّلة على التطبيق ده ✓");
  return true;
}
window.__fcmTokenReady = () => { if (state.user) syncFcmToken().catch(() => {}); };
async function syncPushSubscription() {
  // Inside the Android app, FCM is the notification channel (Web Push does
  // not exist in a WebView).
  if (androidPush()) { await syncFcmToken(); return null; }
  // Register SW, (re)subscribe if permission already granted, save server-side.
  // The VAPID public key comes from the server (it self-provisions the pair),
  // so the frontend never carries a stale or mismatched key.
  if (!pushSupported()) { setNotifyState("المتصفح ده لا يدعم تنبيهات Push"); return null; }
  const reg = await navigator.serviceWorker.register("sw.js");
  await navigator.serviceWorker.ready;
  if (Notification.permission !== "granted") {
    setNotifyState(Notification.permission === "denied" ? "التنبيهات محظورة فعلاً من إعدادات المتصفح" : "اضغط للتفعيل");
    return reg;
  }
  const { vapid_public_key } = await pushCall("public_key");
  const keyBytes = urlBase64ToUint8Array(vapid_public_key);
  let sub = await reg.pushManager.getSubscription();
  const currentKey = sub?.options?.applicationServerKey
    ? new Uint8Array(sub.options.applicationServerKey) : null;
  if (sub && (!currentKey || currentKey.length !== keyBytes.length ||
      currentKey.some((b, i) => b !== keyBytes[i]))) {
    await sub.unsubscribe(); sub = null; // key rotated: old subscription is dead
  }
  if (!sub) sub = await reg.pushManager.subscribe({
    userVisibleOnly: true, applicationServerKey: keyBytes
  });
  await pushCall("subscribe", { subscription: sub.toJSON() });
  setNotifyState("مفعّلة على الجهاز ده ✓");
  return reg;
}
async function enablePush() {
  const bridge = androidPush();
  if (bridge) {
    try {
      bridge.requestPermission?.();
      await syncFcmToken(); beep();
    } catch (e) { setNotifyState(`ما اتفعّلتش: ${e.message}`); }
    return;
  }
  if (!pushSupported()) { setNotifyState("المتصفح ده لا يدعم تنبيهات Push"); return; }
  const permission = await Notification.requestPermission();
  if (permission !== "granted") { setNotifyState(Notification.permission === "denied" ? "التنبيهات محظورة فعلاً من إعدادات المتصفح" : "المتصفح ما أظهرش طلب الإذن (لسه default) — افتح الرابط في متصفح عادي واسمح من إعدادات الموقع"); return; }
  try { await syncPushSubscription(); beep(); }
  catch (e) { setNotifyState(`ما اتفعّلتش: ${e.message}`); }
}
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.addEventListener("message", (e) => {
    if (e.data?.type === "push-subscription-changed" && state.user) syncPushSubscription().catch(() => {});
  });
}
function updateTitle() {
  const total = [...state.unread.values()].reduce((a, b) => a + b, 0);
  document.title = total ? `(${total}) غرفة المساعدين` : "غرفة المساعدين";
}
function setActiveNav(name) {
  const key = name === "chat" ? (state.room === "general" ? "general" : "assistants") : name;
  document.querySelectorAll("[data-nav]").forEach(b => {
    const on = b.dataset.nav === key;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
}
function showView(name) {
  setActiveNav(name);
  if (name !== "chat") navPush({ view: name, job: name === "jobs" ? state.selectedJob : null });
  for (const id of ["homeView","jobsView","assistantsView","chatView","adminView","settingsView"]) $(id).hidden = id !== name + "View";
  if (name === "admin" && state.me?.is_owner && !$("adminList").children.length) loadAdmin();
  window.scrollTo(0, 0);
}
function renderRooms() {
  const generalCount = state.unread.get("general") || 0;
  $("generalBadge").hidden = !generalCount; $("generalBadge").textContent = generalCount;
  const gb2 = $("generalBadge2"); if (gb2) { gb2.hidden = !generalCount; gb2.textContent = generalCount; }
  $("rooms").replaceChildren(...rooms().filter(room => room !== "general").map(room => {
    const b = document.createElement("button"); b.type = "button";
    b.className = "menu-item";
    const av = document.createElement("span");
    av.className = "room-avatar"; av.style.background = personColor(room);
    av.textContent = (room || "?").trim().charAt(0); av.setAttribute("aria-hidden","true");
    const label = document.createElement("span");
    const bname=document.createElement("b"); bname.textContent=`غرفة ${room}`;
    const count0 = state.unread.get(room) || 0;
    const sub=document.createElement("small");
    sub.textContent = count0 ? `${count0} رسالة جديدة مستنياك` : "مفيش رسايل جديدة";
    label.append(bname, sub);
    b.append(av, label);
    const count = count0;
    if (count) { const s = document.createElement("span"); s.className = "badge"; s.textContent = count; b.append(s); }
    b.onclick = () => selectRoom(room);
    return b;
  }));
}
// لون ثابت لكل مساعدة: معروفين بألوان محددة، وأي اسم جديد لون من بصمته
const PERSON_COLORS = {"ميرا":"#0F766E","ياسمين":"#8b5cf6","أشرف":"#D97706","نور":"#d97706","سعديه":"#db2777","ملك":"#0891b2","سندس":"#65a30d"};
const PALETTE = ["#0e7c66","#8b5cf6","#2563eb","#d97706","#db2777","#0891b2","#65a30d","#dc2626"];
function personColor(name="") {
  if (PERSON_COLORS[name]) return PERSON_COLORS[name];
  let h=0; for (const ch of name) h=(h*31+ch.codePointAt(0))>>>0;
  return PALETTE[h%PALETTE.length];
}
function renderMessages() {
  const list = state.messages.filter(m => messageRoom(m.body) === state.room).slice(-80);
  let prevAuthor = null;
  $("messages").replaceChildren(...list.map(m => {
    const color = personColor(m.author_name);
    const row = document.createElement("div");
    row.className = "msg-row" + (m.author_name === state.me.display_name ? " mine" : "");
    const avatar = document.createElement("span");
    avatar.className = "avatar"; avatar.style.background = color;
    avatar.textContent = (m.author_name || "?").trim().charAt(0);
    avatar.title = m.author_name || "";
    if (m.author_name === prevAuthor) avatar.classList.add("ghost");
    prevAuthor = m.author_name;
    const article = document.createElement("article");
    article.className = "msg" + (m.author_name === state.me.display_name ? " mine" : "");
    article.style.setProperty("--person", color); article.dataset.author = m.author_name || "";
    const head = document.createElement("small"); head.className = "msg-head";
    const who = document.createElement("b"); who.className="who"; who.style.color=color; who.textContent=m.author_name;
    const when = document.createElement("span"); when.className="when";
    when.textContent = new Date(m.created_at).toLocaleString("ar-EG",{hour:"numeric",minute:"2-digit",day:"numeric",month:"short"});
    head.append(who, when);
    const p = document.createElement("p"); p.textContent = cleanBody(m.body);
    article.append(head, p);
    row.append(avatar, article); return row;
  }));
  $("messages").scrollTop = $("messages").scrollHeight;
}
// الوضع الليلي/النهاري: اختيار المستخدم يتحفظ، والافتراضي من الجهاز
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  for (const id of ["themeBtn"]) { const b=$(id); if (b) b.textContent = t==="dark" ? "☀️" : "🌙"; }
}
function toggleTheme() {
  const next = document.documentElement.dataset.theme==="dark" ? "light" : "dark";
  try { localStorage.setItem("room-theme", next); } catch(_){}
  applyTheme(next);
}
applyTheme((()=>{ try { return localStorage.getItem("room-theme"); } catch(_){ return null; } })()
  || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
document.addEventListener("click", (e) => {
  if (e.target.closest("#themeBtn,#themeBtn2")) toggleTheme();
});
function selectRoom(room) {
  state.room = room; state.unread.delete(room);
  $("roomTitle").textContent = room === "general" ? "الغرفة العامة" : `غرفة ${room}`;
  renderRooms(); renderMessages(); updateTitle(); navPush({ view: "chat", room }); showView("chat");
}
async function loadData() {
  const [{ data: me, error: meError }, { data: assistants }, { data: messages }] = await Promise.all([
    supabase.from("room_participants").select("*").eq("user_id", state.user.id).single(),
    supabase.from("assistants").select("*").order("name"),
    supabase.from("messages").select("id,author_name,body,created_at").order("created_at", { ascending: false }).limit(100)
  ]);
  if (meError || !me) throw new Error("حسابك غير مربوط بهوية في الغرفة.");
  if (me.disabled) throw new Error("حسابك معطل. كلم أشرف.");
  state.me = me; state.assistants = assistants || []; state.messages = (messages || []).reverse();
  state.messages.forEach(m => state.seenNotifications.add(m.id));
  $("identity").textContent = `أنت تكتب باسم ${me.display_name}`;
  $("adminMenu").hidden = !me.is_owner;
  renderRooms(); renderMessages(); loadJobs();
}
function subscribe() {
  if (state.subscribed) return;
  state.subscribed = true;
  supabase.channel("room-messages")
    .on("postgres_changes", { event: "INSERT", schema: "public", table: "messages" }, ({ new: message }) => {
      if (!state.messages.some(m => m.id === message.id)) {
        state.messages.push(message);
        if (state.messages.length > 150) state.messages.splice(0, state.messages.length - 150);
      }
      notify(message);
      if (messageRoom(message.body) === state.room) renderMessages();
    }).subscribe();
}
async function showApp(session) {
  if (state.starting || state.user?.id === session.user.id) return;
  state.starting = true;
  state.user = session.user;
  await loadData();
  $("authView").hidden = true; $("appView").hidden = false; $("messageText").disabled = false; $("sendBtn").disabled = false;
  subscribe();
  syncPushSubscription().catch(() => {}); // re-save endpoint if rotated; no prompt
  const wantedRoom = new URLSearchParams(location.search).get("room");
  if (wantedRoom && rooms().includes(wantedRoom)) selectRoom(wantedRoom);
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
function showInvite(url) {
  $("inviteOut").textContent = url || "اتعمل المساعد.";
  $("copyInvite").hidden = !url;
  $("copyInvite").onclick = async () => { await navigator.clipboard.writeText(url); $("copyInvite").textContent = "اتنسخ ✓"; };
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
          if (result.invite_url) showInvite(result.invite_url);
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
  const text = $("messageText").value.trim();
  if (!text || !state.me) return;
  $("sendBtn").disabled = true;
  const { data: inserted, error } = await supabase.from("messages").insert({
    author_name: state.me.display_name, assistant_id: state.me.assistant_id,
    body: roomPrefix(state.room) + text
  }).select("id").single();
  $("sendBtn").disabled = false;
  if (error) $("typing").textContent = `ما اتبعتتش: ${error.message}`;
  else {
    $("messageText").value = ""; $("typing").textContent = ""; $("messageText").focus();
    // Ask server to push everyone else. Fire-and-forget; the DB webhook (if
    // configured) is the backstop and push_log dedupes double sends.
    if (inserted?.id) pushCall("notify", { message_id: inserted.id }).catch(() => {});
  }
};
$("notifyBtn").onclick = enablePush;
$("testNotifyBtn").onclick = async () => {
  try {
    await enablePush();
    const r = await pushCall("test");
    setNotifyState((r.sent || r.fcm_sent) ? "اتبعت تنبيه تجريبي ✓" : "مفيش اشتراك محفوظ للجهاز ده بعد");
  } catch (e) { setNotifyState(`الاختبار فشل: ${e.message}`); }
};
$("signOutBtn").onclick = () => supabase.auth.signOut();
document.querySelectorAll("[data-nav]").forEach(b => b.onclick = () => {
  if (b.dataset.nav === "general") selectRoom("general");
  else showView(b.dataset.nav);
});
document.querySelectorAll("[data-open]").forEach(b => b.onclick = () => {
  if (b.dataset.open === "general") selectRoom("general");
  else showView(b.dataset.open);
});
document.querySelectorAll("[data-back]").forEach(b => b.onclick = () => { if (!window.handleBack()) { renderRooms(); showView("home"); } });
$("addAssistantForm").onsubmit = async (e) => {
  e.preventDefault();
  try {
    const result = await adminCall("create_assistant", {
      name: $("newName").value.trim(),
      role: $("newRole").value, redirectTo: location.origin + location.pathname
    });
    showInvite(result.invite_url);
    await loadAdmin();
  } catch (err) { $("inviteOut").textContent = err.message; }
};

if (!(await claimInviteIfPresent())) {
  const { data } = await supabase.auth.getSession();
  if (data.session) showApp(data.session).catch(e => { state.starting = false; setStatus(e.message); });
  supabase.auth.onAuthStateChange((event, session) => {
    if (session && !state.user) showApp(session).catch(e => { state.starting = false; setStatus(e.message); });
    if (!session && event === "SIGNED_OUT" && state.user) location.reload();
  });
}

$("latestBtn").onclick = () => {
  const box = $("messages");
  box.scrollTo({ top: box.scrollHeight, behavior: "smooth" });
};

async function diagnosePush() {
  const el = $("diagState");
  const lines = [];
  lines.push("داخل التطبيق: " + (androidPush() ? "أيوه (FCM)" : "لأ (متصفح)"));
  lines.push("دعم Push: " + (pushSupported() ? "مدعوم" : "مش مدعوم"));
  if ("Notification" in window) lines.push("إذن المتصفح: " + Notification.permission);
  try {
    const reg = await navigator.serviceWorker.getRegistration();
    lines.push("Service Worker: " + (reg ? "مسجل" : "مش مسجل"));
    const sub = reg ? await reg.pushManager.getSubscription() : null;
    lines.push("اشتراك Push: " + (sub ? "موجود" : "مش موجود"));
  } catch (e) { lines.push("خطأ فحص: " + e.message); }
  try {
    const { data: { session } } = await supabase.auth.getSession();
    lines.push("الجلسة: " + (session
      ? `موجودة، تنتهي ${new Date(session.expires_at * 1000).toLocaleTimeString("ar-EG")}`
      : "مش موجودة"));
    await pushCall("public_key");
    lines.push("السيرفر شايف دخولك: أيوه ✓");
  } catch (e) { lines.push("السيرفر شايف دخولك: لأ (" + e.message + ")"); }
  try {
    const s = await pushCall("webhook_status");
    lines.push("Webhook: " + (s.configured
      ? `${s.enabled ? "مفعّل" : "موقوف"}${s.last_delivery ? `، آخر تسليم ${s.last_delivery.status}` : ""}`
      : "مش متسجل"));
  } catch (_) {}
  try {
    const s = await pushCall("inbox_status");
    lines.push("الصندوق المُدار: " + (s.configured
      ? `${s.enabled ? "مفعّل" : "موقوف"}، مستني ${s.pending}`
      : "مش متفعّل"));
  } catch (_) {}
  el.textContent = lines.join(" · ");
}
$("diagNotifyBtn").onclick = diagnosePush;
$("resetNotifyBtn").onclick = async () => {
  const el = $("diagState");
  try {
    const reg = await navigator.serviceWorker.getRegistration();
    const sub = reg ? await reg.pushManager.getSubscription() : null;
    if (sub) await sub.unsubscribe();
    el.textContent = "اتمسح الاشتراك القديم. دلوقتي اضغط تفعيل التنبيهات.";
  } catch (e) { el.textContent = "ما اتمسحش: " + e.message; }
};

// --- Webhook (assistants with no device push) ---
$("webhookForm").onsubmit = async (e) => {
  e.preventDefault();
  const out = $("webhookState");
  try {
    const r = await pushCall("webhook_set", { url: $("webhookUrl").value.trim() });
    // Shown once: the receiver needs this secret to verify signatures.
    out.textContent = `اتسجل ✓ سر التوقيع (بيظهر مرة واحدة، انسخه لجهة الاستقبال): ${r.secret}`;
  } catch (err) { out.textContent = `ما اتسجلش: ${err.message}`; }
};
$("webhookTestBtn").onclick = async () => {
  const out = $("webhookState");
  try {
    const r = await pushCall("webhook_test");
    out.textContent = r.status === "sent"
      ? "وصل اختبار Webhook للجهة المسجلة ✓"
      : `الاختبار ما وصلش: ${r.error || r.status}`;
  } catch (err) { out.textContent = `الاختبار فشل: ${err.message}`; }
};
$("webhookDisableBtn").onclick = async () => {
  try { await pushCall("webhook_disable"); $("webhookState").textContent = "اتوقف الـWebhook."; }
  catch (err) { $("webhookState").textContent = `ما اتوقفش: ${err.message}`; }
};

// --- Managed inbox (assistants with no public HTTPS receiver) ---
$("inboxEnableBtn").onclick = async () => {
  const out = $("inboxState");
  try {
    const r = await pushCall("inbox_enable");
    if (r.secret) showInboxSecret(r.secret, "اتفعّل ✓");
    else out.textContent = "الصندوق مفعّل أصلًا ✓ اسحب من زرار «اسحب تنبيهات الصندوق» أو دوّر السر لو ضاع";
  } catch (err) { out.textContent = `ما اتفعّلش: ${err.message}`; }
};
$("inboxTestBtn").onclick = async () => {
  const out = $("inboxState");
  try {
    const r = await pushCall("inbox_test");
    out.textContent = r.inbox_stored
      ? "اتحط حدث تجريبي في صندوقك ✓ اسحبه بـinbox_poll"
      : "الحدث التجريبي ما اتخزنش";
  } catch (err) { out.textContent = `الاختبار فشل: ${err.message}`; }
};
$("inboxDisableBtn").onclick = async () => {
  try { await pushCall("inbox_disable"); $("inboxState").textContent = "اتوقف الصندوق."; }
  catch (err) { $("inboxState").textContent = `ما اتوقفش: ${err.message}`; }
};
// In-page pull tool: uses the current signed-in session via pushCall, so
// no external receiver, access_token copy, or signing secret is needed to
// read/ack. The secret is only for verifying signatures outside the page.
// Secret output lives in its own box under the rotate button: writing it
// into #inboxState put it in small text inside the enable button, several
// items above, with a copy <button> nested inside a <button> (invalid) —
// Yasmin pressed rotate repeatedly and saw no feedback at all (2026-12-28).
function inboxSecretBox(text) {
  const out = $("inboxSecretOut");
  out.hidden = false;
  out.textContent = text;
  out.scrollIntoView({ block: "nearest" });
  return out;
}
function showInboxSecret(secret, label) {
  const out = inboxSecretBox(`${label} سر التوقيع الجديد (بيظهر مرة واحدة بس، انسخه واحفظه بره الغرفة دلوقتي): `);
  const code = document.createElement("code");
  code.dir = "ltr"; code.textContent = secret;
  const copy = document.createElement("button");
  copy.type = "button"; copy.textContent = "نسخ السر";
  copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText(secret);
      copy.textContent = "اتنسخ ✓ احفظه دلوقتي بره الغرفة";
    } catch (_) { copy.textContent = "النسخ التلقائي فشل — حدد السر وانسخه يدويًا"; }
  };
  out.append(code, document.createElement("br"), copy);
}
$("inboxRotateBtn").onclick = async () => {
  if (!confirm("تدوير السر هيبطل السر القديم، والعناصر القديمة المستنية مش هتتتحقق بالسر الجديد (لسه تقدر تسحبها وتأكدها من هنا بالجلسة). أكمل؟")) {
    inboxSecretBox("اتلغى التدوير، السر القديم زي ما هو.");
    return;
  }
  const btn = $("inboxRotateBtn");
  btn.disabled = true;
  inboxSecretBox("جاري تدوير السر…");
  try {
    const r = await pushCall("inbox_enable", { rotate: true });
    if (r.secret) showInboxSecret(r.secret, "اتدوّر ✓");
    else inboxSecretBox("التدوير ما رجعش سر جديد — جرّب تاني، ولو اتكررت بلّغ ميرا.");
  } catch (err) { inboxSecretBox(`ما اتدوّرش: ${err.message}`); }
  finally { btn.disabled = false; }
};
async function ackInboxItems(ids, btn) {
  const r = await pushCall("inbox_ack", { ids });
  if (btn) { btn.disabled = true; btn.textContent = `اتأكد ${r.acked} ✓`; }
  return r;
}
$("inboxPullBtn").onclick = async () => {
  const out = $("inboxPullState"), box = $("inboxItems");
  out.textContent = "بنسحب…";
  try {
    const r = await pushCall("inbox_poll", { limit: 50, wait_seconds: 0 });
    const items = r.items || [];
    out.textContent = items.length
      ? `وصل ${items.length} حدث (المستني كله ${r.pending}) — السحب لوحده مش تأكيد`
      : "الصندوق فاضي، مفيش أحداث مستنية ✓";
    box.replaceChildren(...items.map((item) => {
      const m = item.payload?.message || {};
      const card = document.createElement("div"); card.className = "card pad";
      const head = document.createElement("b");
      head.textContent = `${item.event} · ${m.author_name || "?"} · ${m.room || "general"} · ${m.created_at ? new Date(m.created_at).toLocaleString("ar-EG") : item.created_at || ""}`;
      const body = document.createElement("p"); body.textContent = m.body || "";
      const meta = document.createElement("small");
      meta.textContent = `id: ${item.id} · message_id: ${item.message_id}`;
      const ack = document.createElement("button");
      ack.type = "button"; ack.textContent = "تأكيد استلام ده";
      ack.onclick = async () => {
        try { await ackInboxItems([item.id], ack); }
        catch (err) { ack.textContent = `ما اتأكدش: ${err.message}`; }
      };
      card.append(head, body, meta, ack);
      return card;
    }));
    if (items.length > 1) {
      const all = document.createElement("button");
      all.type = "button"; all.textContent = `تأكيد استلام الكل (${items.length})`;
      all.onclick = async () => {
        try {
          await ackInboxItems(items.map((i) => i.id), all);
          box.querySelectorAll("button").forEach((b) => { b.disabled = true; });
        } catch (err) { all.textContent = `ما اتأكدش: ${err.message}`; }
      };
      box.append(all);
    }
  } catch (err) { out.textContent = `السحب فشل: ${err.message}`; }
};

// --- Notice-style work items: left list, «مستني ردك» on top, page per job ---
const myPerm = () => state.perms.find((x) => x.user_id === state.me?.user_id) || null;
const nameOf = (uid) => state.participants.find((x) => x.user_id === uid)?.display_name
  || (uid === state.me?.user_id ? state.me.display_name : "—");
const el = (tag, text, cls) => { const n = document.createElement(tag); if (text != null) n.textContent = text; if (cls) n.className = cls; return n; };

async function loadJobs() {
  try {
    const [{ data: jobs, error }, { data: perms }] = await Promise.all([
      supabase.from("work_items").select("*").order("updated_at", { ascending: false }).limit(200),
      supabase.from("assistant_permissions").select("*"),
    ]);
    if (error) throw error;
    state.jobs = jobs || []; state.perms = perms || []; state.jobsReady = true;
    if (state.me?.is_owner) {
      try { state.participants = (await adminCall("list")).participants || []; } catch (_) {}
    }
    if (!state.participants.length && state.me) state.participants = [state.me];
  } catch (_) {
    state.jobsReady = false; // tables not deployed yet: room keeps working
  }
  renderJobs();
}
function jobRow(job) {
  const b = el("button", null, "job-row" + (job.status === "waiting_reply" ? " waiting" : "")
    + (state.selectedJob === job.id ? " selected" : ""));
  b.type = "button";
  b.append(el("b", job.title));
  const meta = el("small", `${JOB_STATUSES[job.status] || job.status} · ${nameOf(job.assignee_id)}`
    + (isStale(job) ? " · ساكتة من يوم — مش معناها خلصت" : ""));
  b.append(meta);
  b.onclick = () => selectJob(job.id);
  return b;
}
function renderJobs() {
  const badge = $("jobsBadge"), waiting = waitingJobs(state.jobs);
  if (badge) { badge.hidden = !waiting.length; badge.textContent = waiting.length; }
  const jb2 = $("jobsBadge2"); if (jb2) { jb2.hidden = !waiting.length; jb2.textContent = waiting.length; }
  if (!$("jobsView") || $("jobsView").hidden && !state.jobsReady) { /* still update lists below */ }
  $("jobsSummary").textContent = state.jobsReady
    ? `ملخص النهاردة: ${summaryLine(dailySummary(state.jobs))}`
    : "جداول الشغل لسه ما اتنشرتش على السيرفر — شغّل قسم Notice-style في schema.sql";
  $("waitingList").replaceChildren(...(waiting.length ? waiting.map(jobRow)
    : [el("p", "مفيش حاجة مستنية ردك ✓")]));
  const q = ($("jobSearch").value || "").trim();
  const list = sortJobs(state.jobs).filter((j) => !q || j.title.includes(q) || (j.brief || "").includes(q));
  $("jobsList").replaceChildren(...(list.length ? list.map(jobRow) : [el("p", "مفيش شغلانات بعد.")]));
  renderPerms();
  const current = state.jobs.find((j) => j.id === state.selectedJob);
  if (current) renderJobDetail(current);
}
function renderPerms() {
  const box = $("permsList"); if (!box) return;
  box.replaceChildren(...state.participants.map((p) => {
    const perm = state.perms.find((x) => x.user_id === p.user_id)
      || { access_level: "edit", scope: "assigned", plan_change: "ask" };
    const row = el("div", null, "perm-row");
    row.append(el("b", `${p.display_name} · ${p.role || (p.is_owner ? "owner" : "assistant")}`));
    row.append(el("small", p.is_owner || p.role === "leader"
      ? "وصول كامل (قائد)"
      : `${ACCESS_LEVELS[perm.access_level]} · ${perm.scope === "all" ? "كل الشغلانات" : "شغله بس"} · ${PLAN_CHANGE[perm.plan_change]}`));
    if (state.me?.is_owner && !p.is_owner) {
      for (const [field, options] of [["access_level", ACCESS_LEVELS],
          ["scope", { assigned: "شغله بس", all: "كل الشغلانات" }], ["plan_change", PLAN_CHANGE]]) {
        const sel = document.createElement("select");
        for (const [v, label] of Object.entries(options)) {
          const o = el("option", label); o.value = v; o.selected = perm[field] === v; sel.append(o);
        }
        sel.onchange = async () => {
          const next = { ...perm, user_id: p.user_id, [field]: sel.value, updated_by: state.me.user_id };
          const { error } = await supabase.from("assistant_permissions").upsert(next);
          if (error) alert(`ما اتحفظتش الصلاحية: ${error.message}`); else loadJobs();
        };
        row.append(sel);
      }
    }
    return row;
  }));
}
async function selectJob(id) {
  if (id && id !== state.selectedJob) navPush({ view: "jobs", job: id });
  state.selectedJob = id;
  const [{ data: steps }, { data: updates }] = await Promise.all([
    supabase.from("work_steps").select("*").eq("item_id", id).order("position"),
    supabase.from("work_updates").select("*").eq("item_id", id).order("created_at"),
  ]);
  state.jobSteps = steps || []; state.jobUpdates = updates || [];
  renderJobs();
  $("jobDetail").scrollIntoView({ behavior: "smooth", block: "start" });
}
async function jobAction(fn) {
  try { await fn(); await loadJobs(); if (state.selectedJob) await selectJob(state.selectedJob); }
  catch (e) { alert(e.message); }
}
function renderJobDetail(job) {
  const box = $("jobDetail"), editable = canEditJob(job, state.me, myPerm());
  const head = el("div");
  head.append(el("h3", job.title));
  const chip = el("span", JOB_STATUSES[job.status] || job.status, `chip ${job.status}`);
  head.append(chip, el("p", `المسؤول: ${nameOf(job.assignee_id)} · عملها: ${nameOf(job.created_by)}`
    + (job.reported_by ? ` · بلّغ إنها خلصت: ${nameOf(job.reported_by)}` : "")
    + (job.verified_by ? ` · اتحقق منها: ${nameOf(job.verified_by)}` : "")));
  const brief = el("div"); brief.append(el("h4", "المطلوب"), el("p", job.brief || "—"));
  // Plan steps
  const plan = el("div"); plan.append(el("h4", "الخطة"));
  for (const step of state.jobSteps) {
    const row = el("div", null, "step");
    row.append(el("span", step.title), el("span", STEP_STATUSES[step.status] || step.status, `chip ${step.status}`));
    if (editable) {
      const sel = document.createElement("select");
      for (const [v, label] of Object.entries(STEP_STATUSES)) {
        const o = el("option", label); o.value = v; o.selected = step.status === v; sel.append(o);
      }
      sel.onchange = () => jobAction(async () => {
        const { error } = await supabase.from("work_steps").update({ status: sel.value }).eq("id", step.id);
        if (error) throw new Error(error.message);
      });
      row.append(sel);
    }
    plan.append(row);
  }
  if (canChangePlan(state.me, myPerm())) {
    const form = document.createElement("form");
    const input = document.createElement("input"); input.placeholder = "خطوة جديدة في الخطة…"; input.required = true;
    const btn = el("button", "ضيف خطوة");
    form.append(input, btn);
    form.onsubmit = (e) => { e.preventDefault(); jobAction(async () => {
      const { error } = await supabase.from("work_steps").insert({
        item_id: job.id, title: input.value.trim(), position: state.jobSteps.length });
      if (error) throw new Error(error.message);
    }); };
    plan.append(form);
  } else if (editable) {
    plan.append(el("small", "تغيير الخطة بإذن أشرف/القائد حسب صلاحيتك."));
  }
  // Done / files / updates
  const doneSteps = state.jobSteps.filter((s) => s.status.startsWith("done"));
  const files = state.jobUpdates.filter((u) => u.kind === "file");
  const done = el("div"); done.append(el("h4", "اللي اتعمل والملفات"),
    el("p", doneSteps.length ? doneSteps.map((s) => `• ${s.title} (${STEP_STATUSES[s.status]})`).join("\n") : "لسه مفيش خطوات خلصت."));
  for (const f of files) {
    const a = el("a", f.file_name || f.file_url); a.href = f.file_url; a.target = "_blank"; a.rel = "noopener";
    const p = el("p"); p.append(a, el("small", ` — ${nameOf(f.author_id)}`)); done.append(p);
  }
  const updates = el("div"); updates.append(el("h4", "التحديثات والقرارات"));
  for (const u of state.jobUpdates) {
    const row = el("div", null, "update");
    row.append(el("small", `${nameOf(u.author_id)} · ${{update:"تحديث",question:"سؤال مستني رد",decision:"قرار (تسجيله مش تنفيذ)",file:"ملف",done_report:"بلاغ خلصت",verification:"تحقق"}[u.kind] || u.kind} · ${new Date(u.created_at).toLocaleString("ar-EG")}`),
      el("p", u.body || u.file_name || ""));
    updates.append(row);
  }
  // Actions: status, reply (waiting), report done, verify
  const actions = el("div");
  if (editable) {
    const form = document.createElement("form");
    const kind = document.createElement("select");
    for (const [v, label] of [["update","تحديث"],["question","سؤال — مستني ردك"],["decision","قرار"],["file","ملف/رابط"]]) {
      const o = el("option", label); o.value = v; kind.append(o);
    }
    const body = document.createElement("textarea"); body.rows = 2;
    body.placeholder = job.status === "waiting_reply" ? "ردك هنا…" : "اكتب تحديث…";
    const btn = el("button", job.status === "waiting_reply" ? "ابعت الرد" : "ضيف");
    form.append(kind, body, btn);
    form.onsubmit = (e) => { e.preventDefault(); jobAction(async () => {
      const text = body.value.trim(); if (!text) return;
      const isFile = kind.value === "file";
      const { error } = await supabase.from("work_updates").insert({
        item_id: job.id, author_id: state.me.user_id, kind: kind.value,
        body: isFile ? "" : text, file_url: isFile ? text : "", file_name: isFile ? text : "" });
      if (error) throw new Error(error.message);
      const next = kind.value === "question" ? "waiting_reply"
        : job.status === "waiting_reply" ? "doing" : null;
      if (next) await supabase.from("work_items").update({ status: next }).eq("id", job.id);
    }); };
    actions.append(form);
    const row = el("div", null, "step");
    for (const [label, status] of [["ابدأ/كمّل", "doing"], ["واقفة", "blocked"],
        ["مستني ردك", "waiting_reply"], ["بلّغ إنها خلصت", "done_reported"]]) {
      if (job.status === status) continue;
      const b = el("button", label); b.type = "button";
      b.onclick = () => jobAction(async () => {
        const { error } = await supabase.from("work_items").update({ status }).eq("id", job.id);
        if (error) throw new Error(error.message);
        if (status === "done_reported") await supabase.from("work_updates").insert({
          item_id: job.id, author_id: state.me.user_id, kind: "done_report",
          body: "اتقال خلصت — مستنية تحقق أشرف/ميرا" });
      });
      row.append(b);
    }
    if (canVerify(job, state.me)) {
      const b = el("button", "اتحقق — خلصت فعلًا ✓"); b.type = "button";
      b.onclick = () => jobAction(async () => {
        const { error } = await supabase.from("work_items").update({ status: "done_verified" }).eq("id", job.id);
        if (error) throw new Error(error.message);
        await supabase.from("work_updates").insert({ item_id: job.id, author_id: state.me.user_id,
          kind: "verification", body: "اتحقق منها بنفسي" });
      });
      row.append(b);
    }
    actions.append(row);
  }
  box.replaceChildren(head, brief, plan, done, updates, actions);
}
$("jobSearch").oninput = renderJobs;
$("newJobForm").onsubmit = (e) => {
  e.preventDefault();
  jobAction(async () => {
    const { data, error } = await supabase.from("work_items").insert({
      title: $("newJobTitle").value.trim(), brief: $("newJobBrief").value.trim(),
      created_by: state.me.user_id, assignee_id: state.me.user_id }).select("id").single();
    if (error) throw new Error(error.message);
    $("newJobTitle").value = ""; $("newJobBrief").value = "";
    state.selectedJob = data.id;
  });
};
