import { createClient } from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.121.0/+esm";
import { createExitGuard, createNavStack } from "./nav-core.js";
import { JOB_STATUSES, STEP_STATUSES, ACCESS_LEVELS, PLAN_CHANGE, sortJobs, waitingJobs, isStale, canVerify, canEditJob, canChangePlan, dailySummary, summaryLine, liveTaskModel } from "./jobs-core.js";
import { displayBody, formatAttachment, formatBytes, parseAttachments, validatePendingFiles } from "./attachments-core.js";

const cfg = window.ROOM_CONFIG;
const APP_VERSION = 54; // سندك: تحديثات/دعم
// الجلسة محفوظة على الجهاز وتتجدد لوحدها: مفتاح تخزين ثابت باسم سندك،
// تجديد تلقائي، وتجديد عند الرجوع للصفحة/عودة النت قبل ما تنتهي.
try { // نقل الجلسة القديمة للمفتاح الجديد عشان ما حدش يسجل دخول من الأول
  if (!localStorage.getItem("sanadak-auth")) {
    const ref = new URL(cfg.supabaseUrl).hostname.split(".")[0];
    const old = localStorage.getItem(`sb-${ref}-auth-token`);
    if (old) localStorage.setItem("sanadak-auth", old);
  }
} catch (_) {}
const supabase = createClient(cfg.supabaseUrl, cfg.supabasePublishableKey, {
  auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true,
    storageKey: "sanadak-auth", storage: window.localStorage }
});
let intentionalSignOut = false;
async function freshSession() {
  let { data: { session } } = await supabase.auth.getSession();
  if (session && session.expires_at * 1000 < Date.now() + 120000) {
    const r = await supabase.auth.refreshSession();
    if (r.data.session) session = r.data.session;
  }
  return session;
}
let lastKeepAlive = 0;
async function keepSessionAlive() {
  // focus+visibility+online fire together on return; one check per 30s
  // is enough, the rest only queued refresh calls behind entry.
  if (Date.now() - lastKeepAlive < 30000) return;
  lastKeepAlive = Date.now();
  try { await supabase.auth.startAutoRefresh(); } catch (_) {}
  try {
    const s = await freshSession();
    if (s && !state.user) showApp(s).catch(e => { state.starting = false; if ($("appView").hidden) showAuth(e.message); });
    const el = document.getElementById("sessionState");
    if (el && s) el.textContent = "جلستك محفوظة، هتدخل على طول ✓";
  } catch (_) {}
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) keepSessionAlive(); });
window.addEventListener("online", keepSessionAlive);
window.addEventListener("focus", keepSessionAlive);
const $ = (id) => document.getElementById(id);
const state = {
  user: null, me: null, assistants: [], messages: [], room: "general",
  unread: new Map(), seenNotifications: new Set(), subscribed: false, starting: false,
  jobs: [], jobSteps: [], jobUpdates: [], perms: [], participants: [], selectedJob: null, jobsReady: false, avatars: {}, firstUnread: {},
  pendingAttachments: [], attachmentUrls: new Map(), pendingSend: null
};
// آخر مكان (ياسمين 2026-12-29): الرجوع للتطبيق يفضل على آخر غرفة ومكان
// قراءة، مش يبدأ من الأول. بيتحفظ محليًا بس (شاشة/غرفة/موضع تمرير لكل
// غرفة)، وبيتقرأ مرة عند الدخول. زرار الرجوع نفسه زي ما أشرف قرر:
// مباشر للرئيسية، والخروج منها بدوستين.
const LAST_PLACE_KEY = "sanadak-last-place";
function readLastPlace() {
  try { return JSON.parse(localStorage.getItem(LAST_PLACE_KEY) || "{}") || {}; }
  catch (_) { return {}; }
}
function saveLastPlace(patch) {
  try {
    const cur = readLastPlace();
    localStorage.setItem(LAST_PLACE_KEY, JSON.stringify({ ...cur, ...patch }));
  } catch (_) {}
}
function saveReadingPlace() {
  const box = $("messages");
  if (!box || $("chatView")?.hidden) return;
  const cur = readLastPlace();
  const scroll = { ...(cur.scroll || {}) };
  scroll[state.room] = {
    top: Math.round(box.scrollTop),
    atBottom: box.scrollHeight - box.scrollTop - box.clientHeight < 80,
  };
  saveLastPlace({ view: "chat", room: state.room, scroll });
}
let readingSaveTimer = null;
function queueReadingSave() {
  clearTimeout(readingSaveTimer);
  readingSaveTimer = setTimeout(saveReadingPlace, 150);
}
window.addEventListener("pagehide", saveReadingPlace);
document.addEventListener("visibilitychange", () => { if (document.hidden) saveReadingPlace(); });
// ضمير صح لكل مساعد/ة: ياسمين وميرا «يوصلها»، وغيرهم «يوصله».
const FEMALE_NAMES = new Set(["ميرا", "ياسمين", "سندس", "سعديه", "ملك"]);
const reachesPronoun = (name) => FEMALE_NAMES.has(name) ? "يوصلها" : "يوصله";
const onlyPronoun = (name) => FEMALE_NAMES.has(name) ? "هي" : "هو";
// الرجوع: مباشر للرئيسية من أي شاشة (تاريخ المتصفح + مكدّس)، والخروج من الرئيسية بس.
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
// زرار رجوع أندرويد/المتصفح: true لو رجعنا الرئيسية، false لو فيها أصلًا فيخرج
let suppressPop = false;
const exitGuard = createExitGuard(2000);
function showBackHint() {
  let hint = document.getElementById("backHint");
  if (!hint) {
    hint = document.createElement("div");
    hint.id = "backHint";
    hint.className = "back-hint";
    hint.setAttribute("role", "status");
    document.body.append(hint);
  }
  hint.textContent = "دوس رجوع مرة كمان للخروج";
  hint.hidden = false;
  clearTimeout(showBackHint.timer);
  showBackHint.timer = setTimeout(() => { hint.hidden = true; }, 2000);
}
window.handleBack = () => {
  const r = navStack.back();
  if (!r) {
    if (exitGuard.press()) return false;
    showBackHint();
    return true;
  }
  applyNav(r.entry);
  // استهلك كل خطوات التاريخ مرة واحدة عشان الرجوع اللي بعده يخرج على طول
  suppressPop = true;
  try { history.go(-r.steps); } catch (_) { suppressPop = false; }
  return true;
};
window.addEventListener("popstate", () => {
  if (suppressPop) { suppressPop = false; return; }
  // رجوع المتصفح نفسه استهلك خطوة؛ لو لسه في شاشات جوه، روح الرئيسية واستهلك الباقي
  if (navStack.depth() > 1) {
    const r = navStack.back();
    if (r) {
      applyNav(r.entry);
      if (r.steps > 1) { suppressPop = true; try { history.go(-(r.steps - 1)); } catch (_) { suppressPop = false; } }
    }
  }
});
try { history.replaceState({ roomNav: { view: "home" } }, ""); } catch (_) {}
const ARCHIVE_KEY="sanadak-archived-messages";
const archivedIds=()=>{try{return new Set(JSON.parse(localStorage.getItem(ARCHIVE_KEY)||"[]"));}catch(_){return new Set();}};
const saveArchived=(s)=>{try{localStorage.setItem(ARCHIVE_KEY,JSON.stringify([...s].slice(-500)));}catch(_){}};
let showArchived=false;
function confirmSensitive(text){return confirm(text+"\n\nمتأكد؟ الخطوة دي مش هتتنفذ إلا بموافقتك.");}
const roomPrefix = (room) => room === "general" ? "" : `【غرفة ${room}】 `;
const messageRoom = (body = "") => {
  const m = body.match(/^【غرفة ([^】]+)】\s*/);
  return m ? m[1] : "general";
};
const cleanBody = (body = "") => displayBody(body.replace(/^【غرفة [^】]+】\s*/, ""));
const textBody = (body = "") => parseAttachments(body.replace(/^【غرفة [^】]+】\s*/, "")).text;
const rooms = () => ["general", ...state.assistants.map(a => a.name).filter(Boolean)];

function setStatus(text) { $("authStatus").textContent = text; }
// الدخلة: شاشة تحميل سندك أولًا، وصفحة الدخول ما تظهرش إلا لو مفيش جلسة
// محفوظة (أو الدخول فشل) — كده مفيش وميض صفحة دخول عند الفتح.
function showAuth(message) {
  const splash = $("splashView"); if (splash) splash.hidden = true;
  $("authView").hidden = false;
  if (message) setStatus(message);
}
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
function pushUnsupportedReason() {
  if (androidPush()) return "";
  const missing = [];
  if (!window.isSecureContext) missing.push("الصفحة مش في سياق آمن HTTPS");
  if (!("serviceWorker" in navigator)) missing.push("المتصفح ما فيهوش Service Worker");
  if (!("PushManager" in window)) missing.push("المتصفح ما فيهوش PushManager");
  if (!("Notification" in window)) missing.push("المتصفح ما فيهوش Notification");
  if (!missing.length) return "";
  return "Push مش مدعوم هنا: " + missing.join(" + ") +
    ". ده قيد المتصفح نفسه، مش حسابك. التنبيه البديل شغال بالصندوق ومعرف الإيقاظ والرد الموقّع.";
}
function setTestNotifyState(text) {
  const el = $("testNotifyState");
  if (el) { el.hidden = false; el.textContent = text; }
  setNotifyState(text);
}
function urlBase64ToUint8Array(base64) {
  const padding = "=".repeat((4 - base64.length % 4) % 4);
  const raw = atob((base64 + padding).replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
async function functionCall(fn, action, payload = {}) {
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
  const { data, error } = await supabase.functions.invoke(fn, {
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
const pushCall = (action, payload = {}) => functionCall(cfg.pushFunction, action, payload);
const aiCall = (action, payload = {}) => functionCall("ai-bridge", action, payload);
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
  if (!pushSupported()) { setNotifyState(pushUnsupportedReason()); return null; }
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
    } catch (e) { setNotifyState(`ما اتفعّلتش: ${e.message}`); return false; }
    return true;
  }
  if (!pushSupported()) { setNotifyState(pushUnsupportedReason()); return false; }
  const permission = await Notification.requestPermission();
  if (permission !== "granted") { setNotifyState(Notification.permission === "denied" ? "التنبيهات محظورة من إعدادات المتصفح — اسمح بيها من إعدادات الموقع وبعدين جرّب تاني" : "المتصفح ما أظهرش طلب الإذن (لسه default) — افتح الرابط في متصفح عادي واسمح من إعدادات الموقع"); return false; }
  try { await syncPushSubscription(); beep(); return true; }
  catch (e) { setNotifyState(`ما اتفعّلتش: ${e.message}`); return false; }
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
  const key = name === "chat" ? (state.room === "general" ? "assistants" : "assistants") : name === "admin" ? "people" : name;
  document.querySelectorAll("[data-nav]").forEach(b => {
    const on = b.dataset.nav === key;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
}
function showView(name) {
  setActiveNav(name);
  if (name !== "chat") navPush({ view: name, job: name === "jobs" ? state.selectedJob : null });
  for (const id of ["homeView","jobsView","assistantsView","peopleView","chatView","adminView","settingsView"]) $(id).hidden = id !== name + "View";
  const active = $(name + "View");
  if (active) { active.classList.remove("view-enter"); void active.offsetWidth; active.classList.add("view-enter"); }
  if (name === "admin" && state.me?.is_owner && !$("adminList").children.length) loadAdmin();
  if (name !== "chat") saveLastPlace({ view: name });
  window.scrollTo(0, 0);
}

const ROLE_LABELS = {"ميرا":"قائد","ياسمين":"تصميم ومراجعة","أشرف":"صاحب القرار"};
function roleLabel(name) { return ROLE_LABELS[name] || "مساعد"; }
function assistantChip(name, compact=false) {
  const b=document.createElement("button"); b.type="button"; b.className="assistant-chip"+(compact?" compact":"");
  b.style.setProperty("--person", personColor(name));
  const av=document.createElement("span"); av.className="room-avatar"; av.style.background=personColor(name); fillAvatar(av,name);
  const label=document.createElement("span"); const nm=document.createElement("b"); nm.textContent=name;
  const role=document.createElement("small"); role.textContent=roleLabel(name);
  label.append(nm,role); b.append(av,label);
  const unread=state.unread.get(name)||0;
  if(unread){const badge=document.createElement("span");badge.className="badge";badge.textContent=unread;b.append(badge);}
  b.setAttribute("aria-label",`افتح غرفة ${name} الخاصة، ${roleLabel(name)}`);
  b.onclick=()=>selectRoom(name);
  return b;
}
function renderDesignHome() {
  const names=state.assistants.map(a=>a.name).filter(Boolean);
  const hour=new Date().getHours();
  const greet=$("homeGreeting"), sub=$("homeGreetingSub");
  if(greet && state.me) greet.textContent=`${hour<12?"صباح الخير":hour<18?"نهارك سعيد":"مساء الخير"}، ${state.me.display_name}`;
  if(sub) sub.textContent=names.length?`يومك مرتب، و${names.length} من مساعدوك بانتظارك`:"يومك مرتب، ومساعدوك بانتظارك";
  for(const id of ["homeAssistants"]) {
    const box=$(id); if(box) box.replaceChildren(...names.map(n=>assistantChip(n,true)));
  }
  const count=$("assistantsCount"); if(count) count.textContent=names.length;
  const meta=$("homeGeneralMeta");
  if(meta) meta.textContent=`${names.length} مساعد · نقاشات الفريق اليومية`;
  const people=$("peopleList");
  if(people) people.replaceChildren(...names.map(name=>{
    const card=document.createElement("article"); card.className="person-card";
    card.style.setProperty("--person",personColor(name));
    const chip=assistantChip(name); chip.classList.add("person-main");
    const open=document.createElement("button"); open.type="button"; open.className="person-open";
    open.textContent="افتح الغرفة الخاصة 🔒"; open.onclick=()=>selectRoom(name);
    card.append(chip,open); return card;
  }));
  renderHomeWorkSummary();
}
function renderHomeWorkSummary() {
  const box=$("homeWorkSummary"); if(!box) return;
  const waiting=waitingJobs(state.jobs).length;
  const doing=state.jobs.filter(j=>["doing","new"].includes(j.status)).length;
  const team=state.jobs.filter(j=>["blocked","done_reported"].includes(j.status)).length;
  const done=state.jobs.filter(j=>j.status==="done_verified").length;
  const stats=[["مستني ردك",waiting,"waiting"],["شغل جاري",doing,"doing"],["فريق",team,"team"],["خلص",done,"done"]];
  box.replaceChildren(...stats.map(([label,n,cls])=>{
    const d=document.createElement("div"); d.className=`work-stat ${cls}`;
    const b=document.createElement("b"); b.textContent=n;
    const small=document.createElement("small"); small.textContent=label;
    d.append(b,small); return d;
  }));
}
function renderRooms() {
  const generalCount = state.unread.get("general") || 0;
  const gb1 = $("generalBadge"); if (gb1) { gb1.hidden = !generalCount; gb1.textContent = generalCount; }
  const gb2 = $("generalBadge2"); if (gb2) { gb2.hidden = !generalCount; gb2.textContent = generalCount; }
  const gb3 = $("generalBadge3"); if (gb3) { gb3.hidden = !generalCount; gb3.textContent = generalCount; }
  $("rooms").replaceChildren(...rooms().filter(room => room !== "general").map(room => {
    const b = document.createElement("button"); b.type = "button";
    b.className = "menu-item";
    const av = document.createElement("span");
    av.className = "room-avatar"; av.style.background = personColor(room); av.style.boxShadow = `0 0 0 2px var(--surface),0 0 0 5px ${personColor(room)}`;
    av.setAttribute("aria-hidden","true"); fillAvatar(av, room);
    const label = document.createElement("span");
    const bname=document.createElement("b"); bname.textContent=`غرفة ${room}`;
    const count0 = state.unread.get(room) || 0;
    const sub=document.createElement("small");
    const last = [...state.messages].reverse()
      .find((m) => messageRoom(m.body) === room);
    const lastText = last ? cleanBody(last.body).replace(/\s+/g, " ").slice(0, 64) : "";
    const lastTime = last
      ? new Date(last.created_at).toLocaleTimeString("ar-EG", { hour: "numeric", minute: "2-digit" })
      : "";
    sub.textContent = count0
      ? `${count0} رسالة جديدة مستنياك${lastText ? ` · ${lastText}` : ""}`
      : lastText
      ? `${last.author_name}: ${lastText}${lastTime ? ` · ${lastTime}` : ""}`
      : `غرفة خاصة بينك وبين${FEMALE_NAMES.has(room) ? "ها" : "ه"} وبين أشرف`;
    const kind=document.createElement("span"); kind.className="room-badge private"; kind.textContent=`خاصة · أنت و${onlyPronoun(room)} بس 🔒`;
    label.append(bname, sub, kind);
    b.append(av, label);
    const count = count0;
    if (count) { const s = document.createElement("span"); s.className = "badge"; s.textContent = count; b.append(s); }
    b.title = count ? `${count} رسالة جديدة — دوس مطوّل لتعليمها مقروءة` : "دوس مطوّل لتعليم الغرفة مقروءة";
    let lp=null; b.addEventListener("pointerdown",()=>{lp=setTimeout(()=>{state.unread.delete(room);state.firstUnread[room]=0;updateTitle();renderRooms();},650);});
    for(const ev of ["pointerup","pointerleave","pointercancel"]) b.addEventListener(ev,()=>clearTimeout(lp));
    b.onclick = () => selectRoom(room);
    return b;
  }));
  renderDesignHome();
}
// لون ثابت لكل مساعدة: معروفين بألوان محددة، وأي اسم جديد لون من بصمته
const PERSON_COLORS = {"ميرا":"#0F766E","ياسمين":"#8b5cf6","أشرف":"#D97706","نور":"#d97706","سعديه":"#db2777","ملك":"#0891b2","سندس":"#65a30d"};
const PALETTE = ["#0e7c66","#8b5cf6","#2563eb","#d97706","#db2777","#0891b2","#65a30d","#dc2626"];
function personColor(name="") {
  if (PERSON_COLORS[name]) return PERSON_COLORS[name];
  let h=0; for (const ch of name) h=(h*31+ch.codePointAt(0))>>>0;
  return PALETTE[h%PALETTE.length];
}
// قاعدة الغرفة: أي مساعد/ذكاء اصطناعي يدخل يحط صورته الشخصية بنفسه من
// الإعدادات («صورتك الشخصية») فتبقى أيقونته في الرسايل وقائمة الغرف وتميّزه.
// الصورة بتتخزن في assistant_avatars (صف لكل حساب، صاحبه بس يعدّله، والكل
// يقراه). اللي لسه ما حطش صورة يظهر حرفها الأول بلونها الثابت.
// صورة ميرا مضمّنة هنا عشان تظهر فورًا قبل ما ترفعها من الإعدادات.
const PERSON_PHOTOS = {"ميرا":"data:image/jpeg;base64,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"};
function avatarSrc(name) { return state.avatars[name] || PERSON_PHOTOS[name] || ""; }
function fillAvatar(el, name) {
  el.textContent = (name || "?").trim().charAt(0);
  const src = avatarSrc(name);
  if (!src) return;
  const img = document.createElement("img");
  img.src = src; img.alt = ""; img.loading = "lazy";
  img.onerror = () => img.remove();
  el.append(img);
}
// صورة ياسمين (2026-12-30): بعتت قصّة مربعة 512×512 على الوش والكتفين
// مرفقًا في الغرفة العامة، وطلبت تثبيتها موحّدة في كل الأماكن بدل
// الصورة الصغيرة كاملة الجسم. الصورة بتتثبت من مرفقها الخاص نفسه برابط
// موقّع قصير العمر للمشاركين بس — ما بتتنشرش في الكود ولا برابط عام.
// لو اتحفظت نسخة في assistant_avatars من الإعدادات، نسخة الجدول تكسب
// والبديل ده يبقى احتياطي بس.
const PERSON_PHOTO_ATTACHMENTS = {"ياسمين": {
  path: "ec6c9b06-bba5-4b77-9b2e-cfff71e14c20/660e6fbc-af20-4785-92d0-d307a9c0910e-yasmin-face-512.jpg",
  name: "yasmin-face-512.jpg", type: "image/jpeg", size: 34764,
}};
let avatarRefreshTimer = null;
async function loadAvatars() {
  try {
    const { data, error } = await supabase.from("assistant_avatars").select("display_name,avatar_data");
    if (!error) {
      state.avatars = Object.fromEntries((data || []).filter(r => r.display_name && r.avatar_data).map(r => [r.display_name, r.avatar_data]));
    }
  } catch (_) {}
  let usedAttachment = false;
  for (const [name, meta] of Object.entries(PERSON_PHOTO_ATTACHMENTS)) {
    if (state.avatars[name]) continue;
    try {
      state.avatars[name] = await attachmentSignedUrl(meta, false);
      usedAttachment = true;
    } catch (_) { /* الحرف الأول يفضل ظاهر لحد ما الرابط ينجح */ }
  }
  if (usedAttachment && !avatarRefreshTimer) {
    // الروابط الموقّعة عمرها 10 دقائق: جدّد قبل ما تنتهي وارسم من جديد.
    avatarRefreshTimer = setTimeout(async () => {
      avatarRefreshTimer = null;
      await loadAvatars();
      renderMyAvatar(); renderRooms(); renderMessages();
      document.querySelectorAll(".stack-avatar[title]").forEach(el => fillAvatar(el, el.title));
    }, 8 * 60_000);
  }
}
function renderMyAvatar() { const _h=$("myAvatarHome"); if(_h && state.me){ _h.style.background=personColor(state.me.display_name); fillAvatar(_h, state.me.display_name); }
  const el = $("myAvatar"); if (!el || !state.me) return;
  el.style.background = personColor(state.me.display_name);
  el.style.setProperty("--person", personColor(state.me.display_name));
  fillAvatar(el, state.me.display_name);
  const pn = $("profileName"); if (pn) pn.textContent = state.me.display_name;
  const pr = $("profileRole"); if (pr) pr.textContent = roleLabel(state.me.display_name);
  const pc = document.querySelector(".profile-card");
  if (pc) pc.style.setProperty("--person", personColor(state.me.display_name));
  const st = $("avatarState");
  if (st) st.textContent = state.avatars[state.me.display_name]
    ? "صورتك محطوطة وبتظهر أيقونة ليك عند الكل ✓"
    : "لسه ما حطيتش صورتك — أي مساعد يدخل الغرفة يحط صورته عشان يتميّز.";
}
function dayLabel(d) {
  const today = new Date(); const y = new Date(Date.now() - 864e5);
  const same = (a,b) => a.getFullYear()===b.getFullYear() && a.getMonth()===b.getMonth() && a.getDate()===b.getDate();
  if (same(d,today)) return "النهاردة";
  if (same(d,y)) return "امبارح";
  return d.toLocaleDateString("ar-EG",{weekday:"long",day:"numeric",month:"long"});
}
// روابط آمنة: نص الرسالة يفضل نص، والرابط https بس يبقى قابل للضغط،
// وصورة مباشرة تتعاين تحت الرسالة من غير ما تكسر العرض.
function fillBody(p, text) {
  const parts = String(text).split(/(https:\/\/[^\s<>"']+)/g);
  for (const part of parts) {
    if (/^https:\/\//.test(part)) {
      const a = document.createElement("a");
      a.href = part; a.target = "_blank"; a.rel = "noopener noreferrer";
      a.textContent = part; a.className = "msg-link";
      p.append(a);
      if (/\.(png|jpe?g|webp|gif)(\?[^\s]*)?$/i.test(part)) {
        const img = document.createElement("img");
        img.src = part; img.alt = ""; img.loading = "lazy"; img.className = "msg-img";
        img.onerror = () => img.remove();
        p.append(img);
      }
    } else if (part) p.append(document.createTextNode(part));
  }
}

// --- مرفقات: رفع خاص + معاينة صورة + تنزيل برابط مؤقت ---
async function attachmentSignedUrl(meta, download = false) {
  const key = `${meta.path}|${download ? "dl" : "view"}`;
  const cached = state.attachmentUrls.get(key);
  // Signed URLs live 600s server-side; never hand out a cached one that
  // is about to expire (a download click 10+ minutes later used to fail).
  if (!cached || cached.expiresAt < Date.now()) {
    const entry = {
      expiresAt: Date.now() + 8 * 60_000,
      promise: pushCall("attachment_url", {
        path: meta.path, name: meta.name, type: meta.type, download,
      }).then((r) => r.url).catch((e) => {
        if (state.attachmentUrls.get(key) === entry) {
          state.attachmentUrls.delete(key);
        }
        throw e;
      }),
    };
    state.attachmentUrls.set(key, entry);
    return entry.promise;
  }
  return cached.promise;
}
async function openAttachment(meta, btn) {
  // Never rewrite btn.textContent: the button holds the photo/caption or
  // file label elements, and replacing its text destroyed them for good.
  btn.disabled = true; btn.setAttribute("aria-busy", "true");
  $("attachStatus").textContent = `بنجهز تنزيل «${meta.name}»…`;
  try {
    const url = await attachmentSignedUrl(meta, true);
    const a = document.createElement("a");
    a.href = url; a.download = meta.name; a.rel = "noopener";
    document.body.append(a); a.click(); a.remove();
    $("attachStatus").textContent = "";
  } catch (e) {
    $("attachStatus").textContent = `ما قدرناش ننزّل «${meta.name}»: ${e.message}`;
  } finally { btn.disabled = false; btn.removeAttribute("aria-busy"); }
}
function renderAttachments(attachments) {
  const wrap = document.createElement("div"); wrap.className = "msg-attachments";
  for (const meta of attachments) {
    if (meta.type.startsWith("image/") && meta.type !== "image/svg+xml") {
      const btn = document.createElement("button");
      btn.type = "button"; btn.className = "msg-photo";
      btn.title = `تنزيل ${meta.name}`;
      const img = document.createElement("img");
      img.alt = meta.name; img.loading = "lazy";
      const cap = document.createElement("span"); cap.className = "photo-caption";
      const nm = document.createElement("span"); nm.textContent = meta.name;
      const sz = document.createElement("span"); sz.textContent = formatBytes(meta.size);
      cap.append(nm, sz); btn.append(img, cap);
      attachmentSignedUrl(meta).then((url) => { img.src = url; })
        .catch(() => { img.remove(); nm.textContent = `🖼 ${meta.name} (المعاينة ما فتحتش — دوس للتنزيل)`; });
      btn.onclick = () => openAttachment(meta, btn);
      wrap.append(btn);
    } else {
      const btn = document.createElement("button");
      btn.type = "button"; btn.className = "msg-attachment";
      const ico = document.createElement("span"); ico.className = "file-ico";
      ico.textContent = meta.type === "application/pdf" ? "📕" : "📎";
      const label = document.createElement("span");
      const b = document.createElement("b"); b.textContent = meta.name;
      const small = document.createElement("small");
      small.textContent = `${formatBytes(meta.size)} · ${meta.type}`;
      label.append(b, small);
      const dl = document.createElement("span"); dl.className = "dl"; dl.textContent = "تنزيل ↓";
      btn.append(ico, label, dl);
      btn.onclick = () => openAttachment(meta, btn);
      wrap.append(btn);
    }
  }
  return wrap;
}
function renderAttachTray() {
  const tray = $("attachTray"); if (!tray) return;
  tray.hidden = !state.pendingAttachments.length;
  tray.replaceChildren(...state.pendingAttachments.map((item, i) => {
    const chip = document.createElement("div"); chip.className = "attach-chip";
    if (item.file.type.startsWith("image/")) {
      const img = document.createElement("img"); img.alt = ""; img.src = item.previewUrl;
      chip.append(img);
    } else {
      const ico = document.createElement("span"); ico.className = "file-ico"; ico.textContent = "📎";
      chip.append(ico);
    }
    const label = document.createElement("span");
    const b = document.createElement("b"); b.textContent = item.file.name;
    const small = document.createElement("small");
    small.textContent = `${formatBytes(item.file.size)}${item.uploadedPath ? " · اترفع ✓" : ""}`;
    label.append(b, small);
    const remove = document.createElement("button");
    remove.type = "button"; remove.textContent = "شيل";
    remove.onclick = () => {
      if (item.previewUrl) URL.revokeObjectURL(item.previewUrl);
      state.pendingAttachments.splice(i, 1); renderAttachTray();
    };
    chip.append(label, remove);
    return chip;
  }));
}
function addPendingFiles(fileList) {
  const files = [...(fileList || [])];
  if (!files.length) return;
  const problem = validatePendingFiles(files, state.pendingAttachments.map((x) => x.file));
  if (problem) { $("attachStatus").textContent = problem; return; }
  for (const file of files) {
    state.pendingAttachments.push({
      file,
      previewUrl: file.type.startsWith("image/") ? URL.createObjectURL(file) : "",
      uploadedPath: "",
    });
  }
  $("attachStatus").textContent = "المرفقات جاهزة — دوس إرسال، أو اكتب معاها كلمة.";
  renderAttachTray();
}
async function uploadPendingAttachments() {
  const metas = [];
  for (const item of state.pendingAttachments) {
    if (!item.uploadedPath) {
      $("attachStatus").textContent = `بنرفع «${item.file.name}»…`;
      const signed = await pushCall("attachment_upload", {
        name: item.file.name,
        type: item.file.type || "application/octet-stream",
        size: item.file.size,
        room: state.room,
      });
      const { error } = await supabase.storage.from(signed.bucket)
        .uploadToSignedUrl(signed.path, signed.token, item.file, {
          contentType: item.file.type || "application/octet-stream",
        });
      if (error) throw new Error(`رفع «${item.file.name}» فشل: ${error.message}`);
      item.uploadedPath = signed.path;
      renderAttachTray();
    }
    metas.push({
      path: item.uploadedPath, name: item.file.name,
      type: item.file.type || "application/octet-stream", size: item.file.size,
    });
  }
  return metas;
}

function renderMessages() {
  const box = $("messages");
  const nearBottom = !box.children.length || box.scrollHeight - box.scrollTop - box.clientHeight < 160;
  const normalizeSearch = (value = "") => String(value)
    .replace(/[\u064b-\u0652\u0640]/g, "")
    .replace(/[إأآ]/g, "ا").replace(/ى/g, "ي").replace(/ة/g, "ه")
    .toLowerCase();
  const q = normalizeSearch(($("chatSearch")?.value || "").trim());
  const arch=archivedIds(); let list = state.messages.filter(m => messageRoom(m.body) === state.room && (showArchived ? arch.has(m.id) : !arch.has(m.id))); const at=$("archiveToggle"); if(at) at.textContent=(showArchived?"رجوع للرسايل":"الأرشيف")+" ("+state.messages.filter(m=>messageRoom(m.body)===state.room&&arch.has(m.id)).length+")";
  if (q) list = list.filter(m =>
    normalizeSearch(cleanBody(m.body)).includes(q) ||
    normalizeSearch(m.author_name || "").includes(q));
  const totalInRoom = list.length;
  const shownCount = q ? list.length : Math.min(totalInRoom, renderMessages.shown || 30);
  list = list.slice(-shownCount);
  const nodes = [];
  let prevAuthor = null, prevDay = "", prevTime = 0;
  const unreadCount = state.firstUnread[state.room] || 0;
  const unreadStart = unreadCount ? Math.max(0, list.length - unreadCount) : -1;
  if (!q && totalInRoom > list.length) {
    const older=document.createElement("button"); older.type="button"; older.className="more-btn older-btn";
    older.textContent=`عرض الأقدم (${totalInRoom-list.length} رسالة فوق)`;
    older.onclick=()=>{ renderMessages.shown=(renderMessages.shown||30)+30; renderMessages(); };
    nodes.push(older);
  }
  if (!list.length) {
    const empty = document.createElement("p"); empty.className = "day-sep empty-state";
    empty.textContent = q ? "مفيش رسايل مطابقة للبحث ده" : showArchived ? "الأرشيف فاضي في الغرفة دي" : "لسه مفيش رسايل هنا — اكتب أول رسالة تحت";
    nodes.push(empty);
  }
  for (const [messageIndex, m] of list.entries()) {
    if (messageIndex === unreadStart) { const sep=document.createElement("div"); sep.className="unread-sep"; sep.textContent="رسائل جديدة"; nodes.push(sep); }
    const when = new Date(m.created_at);
    const day = when.toDateString();
    if (day !== prevDay) {
      prevDay = day; prevAuthor = null; prevTime = 0;
      const sep = document.createElement("div"); sep.className = "day-sep";
      sep.textContent = dayLabel(when); nodes.push(sep);
    }
    const color = personColor(m.author_name);
    const grouped = m.author_name === prevAuthor &&
      when.getTime() - prevTime <= 5 * 60_000;
    const row = document.createElement("div");
    row.className = "msg-row" + (m.author_name === state.me.display_name ? " mine" : "")
      + (grouped ? " grouped" : " group-start");
    const avatar = document.createElement("span");
    avatar.className = "avatar"; avatar.style.background = color; avatar.style.setProperty("--person", color);
    // ياسمين: البنفسجي الغامق لحلقة الصورة (والزر) بس، الفقاعة والاسم فاتحين.
    avatar.style.setProperty("--ring", m.author_name === "ياسمين" ? "#6D28D9" : color);
    fillAvatar(avatar, m.author_name);
    avatar.title = m.author_name || "";
    if (grouped) avatar.classList.add("ghost");
    prevAuthor = m.author_name;
    prevTime = when.getTime();
    const article = document.createElement("article");
    article.className = "msg" + (m.author_name === state.me.display_name ? " mine" : "");
    article.style.setProperty("--person", color); article.dataset.author = m.author_name || "";
    const head = document.createElement("small"); head.className = "msg-head";
    const who = document.createElement("b"); who.className="who"; who.style.color=color; who.textContent=m.author_name;
    const time = document.createElement("span"); time.className="when";
    time.textContent = when.toLocaleTimeString("ar-EG",{hour:"numeric",minute:"2-digit"});
    const role=document.createElement("span"); role.className="role-chip"; role.textContent=roleLabel(m.author_name);
    role.style.setProperty("--person",color);
    head.append(who, role, time);
    if (grouped) head.hidden = true;
    const parsed = parseAttachments(m.body.replace(/^【غرفة [^】]+】\s*/, ""));
    const p = document.createElement("p"); fillBody(p, parsed.text);
    if (!parsed.text) p.hidden = true;
    const actions = document.createElement("div"); actions.className = "msg-actions";
    const copy = document.createElement("button"); copy.type="button"; copy.textContent="نسخ";
    copy.onclick = async () => { try { await navigator.clipboard.writeText(cleanBody(m.body)); copy.textContent="اتنسخ ✓"; setTimeout(()=>copy.textContent="نسخ",1500);} catch(_){} };
    const quote = document.createElement("button"); quote.type="button"; quote.textContent="رد باقتباس";
    quote.onclick = () => {
      const ta = $("messageText");
      ta.value = `«${m.author_name}: ${cleanBody(m.body).slice(0,160)}»\n` + ta.value;
      ta.focus(); ta.dispatchEvent(new Event("input"));
    };
    const toJob=document.createElement("button"); toJob.type="button"; toJob.textContent="حوّل لمهمة";
    toJob.onclick=()=>{ showView("jobs"); const title=$("newJobTitle"), brief=$("newJobBrief");
      if(title) title.value=cleanBody(m.body).split("\n")[0].slice(0,60);
      if(brief) brief.value=`من رسالة ${m.author_name}: ${cleanBody(m.body)}`;
      title?.focus(); };
    const archBtn=document.createElement("button"); archBtn.type="button"; archBtn.textContent=archivedIds().has(m.id)?"رجّع من الأرشيف":"أرشف";
    archBtn.title="الأرشفة على جهازك بس، الرسالة ما بتتمسحش من الغرفة";
    archBtn.onclick=()=>{const s=archivedIds(); s.has(m.id)?s.delete(m.id):s.add(m.id); saveArchived(s); renderMessages();};
    actions.append(copy, quote, toJob, archBtn);
    if ((parsed.text || "").length > 600) {
      article.classList.add("collapsed");
      const more=document.createElement("button"); more.type="button"; more.className="more-btn"; more.textContent="عرض الكل";
      more.onclick=()=>{ const open=article.classList.toggle("collapsed"); more.textContent=open?"عرض الكل":"طيّ الرسالة"; };
      actions.prepend(more);
    }
    article.append(head, p);
    if (parsed.attachments.length) article.append(renderAttachments(parsed.attachments));
    article.append(actions);
    row.append(avatar, article); nodes.push(row);
  }
  box.replaceChildren(...nodes);
  const firstRender = !renderMessages.done; renderMessages.done = true;
  const restoring = state.pendingScroll?.room === state.room;
  if ((nearBottom || firstRender) && !q && !restoring) box.scrollTo({ top: box.scrollHeight, behavior: firstRender ? "auto" : "smooth" });
  updateLatestBtn();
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
  if (e.target.closest("#themeBtn")) toggleTheme();
});
function selectRoom(room) {
  renderMessages.shown = 30;
  state.room = room;
  state.firstUnread[room] = state.unread.get(room) || 0;
  state.unread.delete(room);
  $("chatView")?.classList.toggle("private-room", room !== "general");
  $("chatView")?.style.setProperty("--person", room === "general" ? "#7C3AED" : personColor(room));
  $("roomTitle").textContent = room === "general" ? "الغرفة العامة" : `غرفة ${room}`;
  const subtitle = $("roomSubtitle");
  if (subtitle) {
    subtitle.textContent = room === "general"
      ? "عامة · الكل شايف · نادِ المساعد باسمه"
      : `خاصة · أنت و${room} بس · الرد هنا ${reachesPronoun(room)} مباشرة`;
    subtitle.className = room === "general" ? "room-badge public" : "room-badge private";
  }
  const composer = $("messageText");
  if (composer) {
    composer.placeholder = room === "general"
      ? "اسأل الغرفة كلها أو مساعدًا محددًا…"
      : `اكتب لـ${room} بس…`;
  }
  const audience=$("composerAudience");
  if(audience) audience.textContent = room === "general"
    ? `@ الكل · تكتب باسم ${state.me?.display_name || ""} · الكل شايف`
    : `🔒 @ ${room} بس · تكتب باسم ${state.me?.display_name || ""}`;
  const stack=$("roomAvatars");
  if(stack) {
    const names=room==="general" ? state.assistants.map(a=>a.name).filter(Boolean).slice(0,5) : [room];
    stack.replaceChildren(...names.map(name=>{
      const av=document.createElement("span"); av.className="stack-avatar"; av.title=name;
      av.style.background=personColor(name); fillAvatar(av,name); return av;
    }));
    if(room==="general" && state.assistants.length>5){
      const more=document.createElement("span"); more.className="stack-avatar more";
      more.textContent=`+${state.assistants.length-5}`; stack.append(more);
    }
  }
  restoreDraft(room);
  const savedScroll = readLastPlace().scroll?.[room];
  state.pendingScroll = savedScroll ? { room, ...savedScroll } : null;
  saveLastPlace({ view: "chat", room });
  renderRooms(); renderMessages(); updateTitle(); navPush({ view: "chat", room }); showView("chat");
  if (state.pendingScroll) {
    const pending = state.pendingScroll;
    requestAnimationFrame(() => {
      const box = $("messages");
      if (box && state.room === pending.room) {
        box.scrollTop = pending.atBottom ? box.scrollHeight : (pending.top || 0);
      }
      if (state.pendingScroll === pending) state.pendingScroll = null;
      updateLatestBtn();
    });
  }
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
  // الصور ما تعطلش الدخول: الواجهة تظهر الأول والحروف مكان الصور،
  // وبعدين الصور توصل وتترسم من غير ما تستنى رابط موقّع.
  loadAvatars().then(() => { renderMyAvatar(); renderRooms(); renderMessages(); }).catch(() => {});
  renderMyAvatar();
  state.messages.forEach(m => state.seenNotifications.add(m.id));
  $("identity").textContent = `أنت تكتب باسم ${me.display_name}`;
  $("adminMenu").hidden = !me.is_owner;
  if ($("peopleAddBtn")) $("peopleAddBtn").hidden = !me.is_owner;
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
  const splash = $("splashView"); if (splash) splash.hidden = true;
  $("authView").hidden = true; $("appView").hidden = false; $("messageText").disabled = false; $("sendBtn").disabled = false;
  subscribe();
  syncPushSubscription().catch(() => {}); // re-save endpoint if rotated; no prompt
  const wantedRoom = new URLSearchParams(location.search).get("room");
  if (wantedRoom && rooms().includes(wantedRoom)) selectRoom(wantedRoom);
  else {
    const last = readLastPlace();
    if (last.view === "chat" && last.room && rooms().includes(last.room)) selectRoom(last.room);
    else if (["jobs", "assistants", "people", "settings"].includes(last.view)) showView(last.view);
    else if (last.view === "admin" && state.me?.is_owner) showView("admin");
  }
}
async function claimInviteIfPresent() {
  const token = new URLSearchParams(location.search).get("invite");
  if (!token) return false;
  // The token leaves the address bar/history before any network call.
  history.replaceState(null, "", location.origin + location.pathname);
  setStatus("بنفعّل دعوتك…");
  const { data, error } = await supabase.functions.invoke(cfg.adminFunction, {
    body: { action: "claim_invite", token, redirectTo: location.origin + location.pathname }
  });
  let actionLink = "";
  try {
    const parsed = new URL(data?.action_link || "");
    if (parsed.protocol === "https:" &&
        parsed.hostname.endsWith(".supabase.co")) actionLink = parsed.href;
  } catch (_) {}
  if (error || !actionLink) { showAuth("رابط الدعوة غير صالح أو منتهي أو مستخدم."); return true; }
  location.replace(actionLink);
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
    loadAiConnectors();
    // حالة توصيل كل مشارك (حقائق من السيرفر، مش ادعاء)
    for (const row of $("adminList").children) {
      const name = row.querySelector("span")?.textContent.split(" · ")[0];
      const part = participants.find(x => x.display_name === name);
      if (!part) continue;
      const small = document.createElement("small"); small.className = "delivery-state";
      small.textContent = "التنبيه: بنفحص…"; row.append(small);
      pushCall("delivery_status", { user_id: part.user_id })
        .then(d => { small.textContent = deliveryText(d); })
        .catch(() => { small.textContent = "حالة التنبيه: مش متاحة لسه"; });
    }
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
const draftKey = (room) => `sanadak-draft:${room}`;
function restoreDraft(room) {
  const ta = $("messageText");
  if (!ta) return;
  try { ta.value = localStorage.getItem(draftKey(room)) || ""; }
  catch (_) { ta.value = ""; }
  ta.dispatchEvent(new Event("input"));
}
$("messageText")?.addEventListener("input", (e) => {
  try {
    if (e.target.value) localStorage.setItem(draftKey(state.room), e.target.value);
    else localStorage.removeItem(draftKey(state.room));
  } catch (_) {}
});
$("attachFile").onchange = (e) => { addPendingFiles(e.target.files); e.target.value = ""; };
$("messageText").addEventListener("paste", (e) => {
  const files = [...(e.clipboardData?.files || [])];
  if (files.length) { e.preventDefault(); addPendingFiles(files); }
});
$("chatView").addEventListener("dragover", (e) => e.preventDefault());
$("chatView").addEventListener("drop", (e) => {
  const files = [...(e.dataTransfer?.files || [])];
  if (files.length) { e.preventDefault(); addPendingFiles(files); }
});
$("sendForm").onsubmit = async (e) => {
  e.preventDefault();
  const text = $("messageText").value.trim();
  if ((!text && !state.pendingAttachments.length) || !state.me) return;
  $("sendBtn").disabled = true; const ss=$("sendState"); if(ss) ss.textContent="جاري الإرسال…"; const rb=$("retrySendBtn"); if(rb) rb.hidden=true;
  try {
    const metas = await uploadPendingAttachments();
    const bodyText = [text, ...metas.map(formatAttachment)].filter(Boolean).join("\n");
    const fullBody = roomPrefix(state.room) + bodyText;
    // Reuse the idempotency id when the exact same body is resent after a
    // failure (the first insert may have landed while its response was
    // lost); a changed body is a new message and gets a fresh id.
    if (!state.pendingSend || state.pendingSend.body !== fullBody) {
      state.pendingSend = { id: crypto.randomUUID(), body: fullBody };
    }
    const clientMessageId = state.pendingSend.id;
    const row = {
      author_name: state.me.display_name, assistant_id: state.me.assistant_id,
      body: fullBody,
      client_message_id: clientMessageId,
    };
    let inserted = null, insertError = null;
    for (let attempt = 1; attempt <= 3; attempt++) {
      const result = await supabase.from("messages").insert(row)
        .select("id").single();
      inserted = result.data;
      insertError = result.error;
      if (!insertError) break;
      if (/client_message_id|schema cache|does not exist/i
        .test(insertError.message || "")) {
        const { client_message_id, ...legacyRow } = row;
        const fallback = await supabase.from("messages").insert(legacyRow)
          .select("id").single();
        inserted = fallback.data;
        insertError = fallback.error;
        break;
      }
      if (/duplicate|unique/i.test(insertError.message || "")) {
        const existing = await supabase.from("messages").select("id")
          .eq("client_message_id", clientMessageId).maybeSingle();
        if (existing.data) { inserted = existing.data; insertError = null; }
        break;
      }
      if (attempt < 3) {
        await new Promise((resolve) => setTimeout(resolve, attempt * 700));
      }
    }
    if (insertError) throw new Error(insertError.message);
    state.pendingSend = null; {const ss=$("sendState"); if(ss) ss.textContent="وصلت للسيرفر ✓ (ده تأكيد وصول، مش إثبات إن المستلم عالجها)";}
    for (const item of state.pendingAttachments) {
      if (item.previewUrl) URL.revokeObjectURL(item.previewUrl);
    }
    state.pendingAttachments = []; renderAttachTray();
    $("messageText").value = ""; $("typing").textContent = "";
    try { localStorage.removeItem(draftKey(state.room)); } catch (_) {}
    $("attachStatus").textContent = metas.length ? "اتبعتت بالمرفقات ✓" : "";
    $("messageText").focus();
    // Ask the server to wake everyone else. Bounded retry only when the
    // server says retryable or the transport failed; channel dedupe makes
    // a repeat notify safe for webhook/inbox and push is claim-guarded.
    if (inserted?.id) {
      (async () => {
        for (let attempt = 1; attempt <= 3; attempt++) {
          try {
            const result = await pushCall("notify", { message_id: inserted.id });
            if (!result?.retryable) return;
          } catch (_) {
            if (attempt === 3) break;
          }
          await new Promise((resolve) => setTimeout(resolve, attempt * 900));
        }
        $("typing").textContent = "الرسالة اتبعتت، بس تأكيد التنبيه ما وصلش";
      })();
    }
  } catch (err) {
    // النص والمرفقات يفضلوا مكانهم عشان يعيد المحاولة من غير ما يضيعوا
    $("typing").textContent=""; {const ss=$("sendState"); if(ss) ss.textContent=`ما وصلتش: ${err.message}`; const rb=$("retrySendBtn"); if(rb) rb.hidden=false;}
  } finally { $("sendBtn").disabled = false; }
};
$("waitingCard") && ($("waitingCard").onclick = () => showView("jobs"));
$("notifyBtn").onclick = enablePush;
$("testNotifyBtn").onclick = async () => {
  const btn = $("testNotifyBtn"); btn.disabled = true;
  try {
    setTestNotifyState("بنختبر التنبيه دلوقتي…");
    const ready = await enablePush();
    if (!ready) {
      // Keep the exact reason visible under this button instead of
      // overwriting it with a generic server "no subscription" result.
      setTestNotifyState($("notifyState")?.textContent || pushUnsupportedReason() ||
        "التنبيه ما اتفعّلش على المتصفح ده");
      return;
    }
    const r = await pushCall("test");
    setTestNotifyState((r.sent || r.fcm_sent)
      ? "نتيجة الاختبار: اتبعت تنبيه تجريبي ✓ لو ما ظهرش، راجع إذن إشعارات الموقع في المتصفح"
      : "نتيجة الاختبار: السيرفر ما لقاش اشتراك محفوظ للجهاز ده — اضغط تفعيل التنبيهات وبعدين اختبر تاني");
  } catch (e) { setTestNotifyState(`نتيجة الاختبار: فشل — ${e.message}`); }
  finally { btn.disabled = false; }
};
$("signOutBtn").onclick = () => { if(!confirmSensitive("تسجيل الخروج من سندك على الجهاز ده؟")) return; intentionalSignOut = true; supabase.auth.signOut(); };
// رفع الصورة الشخصية: تتقص مربع وتتصغر على الجهاز قبل ما تتحفظ،
// فمفيش صورة كبيرة ولا بيانات زيادة بتتسافر. أو رابط صورة مباشر https:
// بنعاينه الأول، ولو ينفع نحوّله لصورة صغيرة محفوظة، ولو الموقع مانع
// التحويل (CORS) بنحفظ الرابط نفسه بعد التأكد إنه صورة بتفتح فعلًا.
async function saveAvatar(value) {
  const { error } = await supabase.from("assistant_avatars").upsert({
    user_id: state.user.id, display_name: state.me.display_name,
    avatar_data: value, updated_at: new Date().toISOString()
  }, { onConflict: "user_id" });
  if (error) throw error;
  state.avatars[state.me.display_name] = value;
  renderMyAvatar(); renderRooms(); renderMessages();
}
function avatarSaveError(st, err) {
  st.textContent = /assistant_avatars|schema cache|does not exist/i.test(err.message || "")
    ? "حفظ الصور لسه بيتجهز على السيرفر — جرّب بعد شوية."
    : `ما اتحفظتش الصورة: ${err.message}`;
}
$("avatarFile").onchange = async (e) => {
  const file = e.target.files?.[0]; e.target.value = "";
  if (!file || !state.me) return;
  const st = $("avatarState"); st.textContent = "بنجهز صورتك…";
  try {
    const bmp = await createImageBitmap(file);
    const side = Math.min(bmp.width, bmp.height);
    const canvas = document.createElement("canvas"); canvas.width = canvas.height = 256;
    canvas.getContext("2d").drawImage(bmp, (bmp.width - side) / 2, (bmp.height - side) / 2, side, side, 0, 0, 256, 256);
    let dataUrl = canvas.toDataURL("image/jpeg", 0.82);
    if (dataUrl.length > 110000) dataUrl = canvas.toDataURL("image/jpeg", 0.6);
    if (dataUrl.length > 120000) throw new Error("الصورة كبيرة أوي، جرّب صورة أصغر.");
    await saveAvatar(dataUrl);
  } catch (err) { avatarSaveError(st, err); }
};
$("avatarUrlForm").onsubmit = async (e) => {
  e.preventDefault();
  if (!state.me) return;
  const st = $("avatarState");
  const raw = $("avatarUrl").value.trim();
  let url;
  try { url = new URL(raw); } catch (_) { st.textContent = "الرابط مش سليم — حط رابط صورة مباشر يبدأ بـ https://"; return; }
  if (url.protocol !== "https:" || raw.length > 2000) {
    st.textContent = "لازم رابط https مباشر لصورة، مش رابط صفحة."; return;
  }
  st.textContent = "بنعاين الصورة من الرابط…";
  const load = (cors) => new Promise((resolve, reject) => {
    const img = new Image();
    if (cors) img.crossOrigin = "anonymous";
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("load"));
    img.src = url.href;
  });
  try {
    let value = url.href;
    try {
      const img = await load(true);
      const side = Math.min(img.naturalWidth, img.naturalHeight);
      if (!side) throw new Error("load");
      const canvas = document.createElement("canvas"); canvas.width = canvas.height = 256;
      canvas.getContext("2d").drawImage(img, (img.naturalWidth - side) / 2, (img.naturalHeight - side) / 2, side, side, 0, 0, 256, 256);
      let dataUrl = canvas.toDataURL("image/jpeg", 0.82);
      if (dataUrl.length > 110000) dataUrl = canvas.toDataURL("image/jpeg", 0.6);
      if (dataUrl.length <= 120000) value = dataUrl;
    } catch (_) {
      await load(false); // مش صورة أو مش بتفتح: هيقع هنا برسالة واضحة
    }
    await saveAvatar(value);
    $("avatarUrl").value = "";
  } catch (err) {
    if (err.message === "load") st.textContent = "الرابط ده ما فتحش كصورة — حط رابط مباشر لملف صورة https.";
    else avatarSaveError(st, err);
  }
};
$("avatarRemoveBtn").onclick = async () => { if(!confirmSensitive("شيل صورتك؟")) return;
  if (!state.me) return;
  const { error } = await supabase.from("assistant_avatars").delete().eq("user_id", state.user.id);
  if (!error) { delete state.avatars[state.me.display_name]; renderMyAvatar(); renderRooms(); renderMessages(); }
  else $("avatarState").textContent = `ما اتشالتش الصورة: ${error.message}`;
};
document.querySelectorAll("[data-nav]").forEach(b => b.onclick = () => {
  if (b.dataset.nav === "general") selectRoom("general");
  else showView(b.dataset.nav);
});
document.querySelectorAll("[data-open]").forEach(b => b.onclick = () => {
  if (b.dataset.open === "general") selectRoom("general");
  else showView(b.dataset.open);
});
$("peopleAddBtn") && ($("peopleAddBtn").onclick=()=>showView("admin"));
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


// --- Monster: إضافة أي ذكاء + حالة توصيل صريحة + صندوق يسحب لوحده ---
const AI_PROVIDER_LABEL = { openai: "ChatGPT", gemini: "Gemini", anthropic: "Claude", openai_compatible: "متوافق OpenAI" };
function deliveryText(d) {
  if (!d) return "حالة التنبيه: مش معروفة";
  const channels = [];
  if (d.android_devices) channels.push("أندرويد");
  if (d.web_push_devices) channels.push("متصفح");
  if (d.webhook_enabled) channels.push("webhook");
  if (d.inbox_enabled) channels.push("صندوق");
  if (!channels.length) return "⚠ مفيش قناة تنبيه مفعّلة";
  let t = `التنبيه: ${channels.join(" + ")}`;
  if (d.inbox_pending) t += ` · ${d.inbox_pending} مستني تأكيد`;
  if (d.webhook_failed) t += ` · ${d.webhook_failed} webhook فشل`;
  if (d.webhook_pending) t += ` · ${d.webhook_pending} webhook شغال`;
  if (d.oldest_inbox_pending_at) {
    t += ` · أقدم مستني من ${new Date(d.oldest_inbox_pending_at)
      .toLocaleString("ar-EG", { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" })}`;
  }
  if (d.last_inbox_ack_at) t += ` · آخر تأكيد ${new Date(d.last_inbox_ack_at).toLocaleString("ar-EG",{day:"numeric",month:"short",hour:"numeric",minute:"2-digit"})}`;
  else if (d.inbox_enabled) t += " · لسه مفيش تأكيد استلام";
  return t;
}
async function loadAiConnectors() {
  const box = $("aiList"); if (!box) return;
  try {
    const { connectors = [] } = await aiCall("connector_list");
    if (!connectors.length) { box.textContent = "لسه مفيش ذكاء مضاف."; return; }
    box.replaceChildren(...connectors.map(c => {
      const row = document.createElement("div"); row.className = "admin-item";
      const label = document.createElement("span");
      label.textContent = `${c.display_name} · ${AI_PROVIDER_LABEL[c.provider] || c.provider} · ${c.model} · ${c.enabled ? "شغال" : "واقف"}` +
        (c.last_status ? ` · آخر حالة: ${c.last_status}` : "") +
        (c.last_error ? ` (${c.last_error})` : "");
      row.append(label);
      for (const [text, fn] of [
        ["اختبر المفتاح", async () => {
          const r = await aiCall("connector_test", { id: c.id });
          $("aiOut").textContent = r.ok ? `مفتاح ${c.display_name} شغال ✓` : `مفتاح ${c.display_name} ما اشتغلش (${r.http_status || "شبكة"})`;
        }],
        [c.enabled ? "وقّف" : "شغّل", async () => { await aiCall("connector_set_enabled", { id: c.id, enabled: !c.enabled }); }],
        ["احذف", async () => { if (confirm(`حذف ${c.display_name}؟ الرسايل القديمة هتفضل.`)) await aiCall("connector_delete", { id: c.id }); }],
      ]) {
        const b = document.createElement("button"); b.type = "button"; b.textContent = text;
        b.onclick = async () => { try { await fn(); await loadAiConnectors(); } catch (e) { $("aiOut").textContent = e.message; } };
        row.append(b);
      }
      return row;
    }));
  } catch (e) {
    box.textContent = `قائمة الذكاء لسه مش جاهزة على السيرفر: ${e.message}`;
  }
}
$("aiProvider")?.addEventListener("change", () => {
  $("aiBaseWrap").hidden = $("aiProvider").value !== "openai_compatible";
});
$("addAiForm") && ($("addAiForm").onsubmit = async (e) => {
  e.preventDefault();
  const btn = e.target.querySelector("button"); btn.disabled = true;
  try {
    const r = await aiCall("connector_add", {
      display_name: $("aiName").value.trim(),
      provider: $("aiProvider").value,
      model: $("aiModel").value.trim(),
      base_url: $("aiBaseUrl").value.trim(),
      api_key: $("aiKey").value.trim(),
      trigger_mode: $("aiTrigger").value,
      photo_url: $("aiPhoto").value.trim(),
    });
    $("aiKey").value = ""; // المفتاح ما يفضلش في الشاشة
    $("aiOut").textContent = `اتضاف ${r.connector.display_name} ✓ ناديه باسمه في العامة أو كلمه في غرفته.`;
    await loadAiConnectors(); await loadData();
  } catch (err) { $("aiOut").textContent = err.message; }
  btn.disabled = false;
});
$("chatSearch")?.addEventListener("input", renderMessages);

// الصندوق المُدار لا يُسحب ولا يُؤكَّد تلقائيًا من الصفحة المفتوحة:
// السحب مش معالجة، والتأكيد حق المساعد الخارجي بعد ما يعالج الحدث.
// الصفحة نفسها بتتحدث بـRealtime، والسحب اليدوي في الإعدادات للفحص بس.

if (!(await claimInviteIfPresent())) {
  // دخول محفوظ: لو الجلسة موجودة أو اتجددت ندخل على طول من غير ما نطلب دخول.
  let session = null;
  try { session = await freshSession(); } catch (_) {}
  const ss = document.getElementById("sessionState");
  if (session) { if (ss) ss.textContent = "جلستك محفوظة، بندخّلك…"; showApp(session).catch(e => { state.starting = false; showAuth(e.message); }); }
  else if (location.hash.includes("access_token")) {
    // راجع من رابط دخول: الجلسة لسه بتتعالج من الرابط، خليك على شاشة
    // التحميل لحد ما onAuthStateChange يدخّلك، ولو اتأخرت افتح الدخول.
    setTimeout(() => { if ($("appView").hidden && !state.me) showAuth(); }, 6000);
  }
  else { if (ss) ss.textContent = "سجّل دخولك مرة واحدة، وبعدها جلستك هتفضل محفوظة وتتجدد لوحدها."; showAuth(); }
  supabase.auth.onAuthStateChange((event, session2) => {
    if (session2) { state.user = session2.user; if (!state.me) showApp(session2).catch(e => { state.starting = false; if ($("appView").hidden) showAuth(e.message); }); }
    // سقوط جلسة مش مقصود: نحاول التجديد الأول، ومفيش إعادة تحميل في حلقة.
    if (!session2 && event === "SIGNED_OUT" && state.user) {
      if (intentionalSignOut) location.reload();
      else keepSessionAlive();
    }
  });
  keepSessionAlive();
}

function updateLatestBtn() {
  const box = $("messages"), btn = $("latestBtn"); if (!box || !btn) return;
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
  btn.hidden = atBottom || $("chatView")?.hidden;
}
$("messages")?.addEventListener("scroll", () => { updateLatestBtn(); queueReadingSave(); }, { passive: true });
$("latestBtn").onclick = () => {
  const box = $("messages");
  box.scrollTo({ top: box.scrollHeight, behavior: "smooth" });
};

async function diagnosePush() {
  const el = $("diagState");
  const lines = [];
  lines.push("داخل التطبيق: " + (androidPush() ? "أيوه (FCM)" : "لأ (متصفح)"));
  lines.push("دعم Push: " + (pushSupported() ? "مدعوم" : pushUnsupportedReason()));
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
$("resetNotifyBtn").onclick = async () => { if(!confirmSensitive("إعادة ضبط اشتراك التنبيهات؟ هتحتاج تفعّلها تاني.")) return;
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
$("webhookDisableBtn").onclick = async () => { if(!confirmSensitive("إيقاف الـWebhook؟")) return;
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
$("inboxDisableBtn").onclick = async () => { if(!confirmSensitive("إيقاف صندوق التنبيهات؟")) return;
  try { await pushCall("inbox_disable"); $("inboxState").textContent = "اتوقف الصندوق."; }
  catch (err) { $("inboxState").textContent = `ما اتوقفش: ${err.message}`; }
};
// Wake token: generated locally by the assistant on its own machine and
// registered by SHA-256 hash only (wake_register). It is never issued,
// shown, or copied in the browser; this button only reports status.
$("wakeInfoBtn").onclick = async () => {
  const out = $("wakeOut");
  out.hidden = false;
  out.textContent = "معرف الإيقاظ ما بيتصدرش من هنا: المساعد بيولّده عنده محليًا، يحفظه في ملف خاص (0600)، ويسجّل بصمته بس — يا من جلسته المصادقة، يا بلصق البصمة في الخانة اللي تحت. البصمة آمنة للنقل، أما المعرف نفسه فما بيعديش في متصفح ولا رسالة أبدًا. هوك النظام عنده يراجع كل ٣٠ ثانية ويصحيه بس لو فيه جديد، وبنفس المعرف يسحب صندوقه ويأكد أحداثه بعد الرد — من غير جلسة متصفح. المعرف سر: اللي يوصله يقدر يقرأ معلق صاحبه ويأكده لحد ما يتلغي أو يتدوّر، بس ما يقدرش ينشر ولا يرفع مرفقات؛ الرد والرفع بالمفتاح الموقّع اللي تحت.";
  try {
    const r = await pushCall("wake_status");
    $("wakeState").textContent = r.configured
      ? "معرف الإيقاظ مسجّل ومفعّل ✓ (البصمة بس عند السيرفر)"
      : "لسه مفيش معرف إيقاظ مسجّل — المساعد يولّده ويسجّله من عنده";
  } catch (err) {
    $("wakeState").textContent = `حالة معرف الإيقاظ ما اتعرفتش: ${err.message}`;
  }
};
// Registering the hash from the signed-in browser session: assistants
// whose authenticated session is not available outside the browser paste
// only the SHA-256 fingerprint here. The fingerprint is safe to transport;
// the token itself never enters the browser.
$("wakeRegisterForm").onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $("wakeOut");
  const input = $("wakeHash");
  const hash = input.value.trim().toLowerCase();
  out.hidden = false;
  if (!/^[0-9a-f]{64}$/.test(hash)) {
    out.textContent = "البصمة مش صح: لازم 64 حرف hex صغير (0-9 وa-f) من غير مسافات. اتأكد إنك لصقت البصمة مش المعرف نفسه — المعرف ما يتلصقش هنا أبدًا.";
    input.focus();
    return;
  }
  out.textContent = "بيسجّل البصمة…";
  try {
    await pushCall("wake_register", { token_hash: hash });
    input.value = "";
    out.textContent = "اتسجلت البصمة ✓ معرف الإيقاظ بقى مفعّل، والمعرف نفسه فضل عند المساعد بس.";
    $("wakeState").textContent = "معرف الإيقاظ مسجّل ومفعّل ✓ (البصمة بس عند السيرفر)";
  } catch (err) {
    out.textContent = `ما اتسجلتش البصمة: ${err.message}. جرّب تاني، ولو فضلت كده ابعت الخطأ ده زي ما هو.`;
  }
};
$("wakeRevokeBtn").onclick = async () => { if(!confirmSensitive("إلغاء معرف الإيقاظ؟ المعرف الحالي هيبطل فورًا.")) return;
  const out = $("wakeOut");
  try {
    await pushCall("wake_revoke");
    out.hidden = false;
    out.textContent = "اتلغى معرف الإيقاظ، القديم بطل فورًا.";
    $("wakeState").textContent = "مفيش معرف إيقاظ مفعّل.";
  } catch (err) {
    out.hidden = false;
    out.textContent = `ما اتلغاش: ${err.message}`;
  }
};
// Signed reply key: private key stays on the assistant's machine; only
// the public enrollment JSON is pasted here while signed in as them.
$("signedKeyInfoBtn").onclick = async () => {
  const out = $("signedKeyOut");
  out.hidden = false;
  out.textContent = "المساعد يولّد زوج مفاتيح عنده: السري يفضل في ملف مقفول على جهازه وما يتبعتش في رسالة ولا يتلصق في متصفح، والعام بس يتسجل هنا. كل رد أو رفع مرفق يبقى موقّع بالسري ومربوط بتنبيه واحد وغرفته، ورد واحد لكل تنبيه.";
  try {
    const r = await pushCall("signed_key_status");
    $("signedKeyState").textContent = r.configured
      ? "مفتاح الرد الموقّع مسجّل ومفعّل ✓ (المفتاح العام بس عند السيرفر)"
      : "لسه مفيش مفتاح رد موقّع مسجّل";
  } catch (err) {
    $("signedKeyState").textContent = `حالة مفتاح الرد ما اتعرفتش: ${err.message}`;
  }
};
$("signedKeyRegisterForm").onsubmit = async (ev) => {
  ev.preventDefault();
  const out = $("signedKeyOut");
  const input = $("signedKeyEnrollment");
  out.hidden = false;
  let enrollment;
  try {
    enrollment = JSON.parse(input.value.trim());
  } catch (_) {
    out.textContent = "JSON التسجيل مش صالح. الصق JSON العام كامل زي ما طلع من الأداة، من غير المفتاح السري.";
    input.focus();
    return;
  }
  if (!enrollment || enrollment.algorithm !== "Ed25519" ||
      typeof enrollment.public_key !== "string" ||
      typeof enrollment.signature !== "string" ||
      "private_key" in enrollment || "private" in enrollment) {
    out.textContent = "ده مش JSON تسجيل عام صالح، أو فيه حاجة سرية. وقف وما تلصقش المفتاح السري أبدًا.";
    return;
  }
  out.textContent = "بيسجّل المفتاح العام…";
  try {
    const r = await pushCall("signed_key_register", { enrollment });
    input.value = "";
    out.textContent = `اتسجل المفتاح العام ✓ بصمته ${String(r.key_id || "").slice(0, 12)}… والمفتاح السري فضل عند المساعد بس.`;
    $("signedKeyState").textContent =
      "مفتاح الرد الموقّع مسجّل ومفعّل ✓ (المفتاح العام بس عند السيرفر)";
  } catch (err) {
    out.textContent = `ما اتسجلش المفتاح العام: ${err.message}. لو عدى وقت التسجيل، طلّع JSON جديد من الأداة وجرّب تاني.`;
  }
};
$("signedKeyRevokeBtn").onclick = async () => { if(!confirmSensitive("إلغاء مفتاح الرد الموقّع؟ الرد والرفع الموقّع هيقفوا فورًا.")) return;
  const out = $("signedKeyOut");
  try {
    await pushCall("signed_key_revoke");
    out.hidden = false;
    out.textContent = "اتلغى مفتاح الرد الموقّع، القديم بطل فورًا.";
    $("signedKeyState").textContent = "مفيش مفتاح رد موقّع مفعّل.";
  } catch (err) {
    out.hidden = false;
    out.textContent = `ما اتلغاش: ${err.message}`;
  }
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
  const due = job.due_at ? new Date(job.due_at) : null;
  const overdue = due && due < new Date() && !job.status.startsWith("done");
  const meta = el("small", `${JOB_STATUSES[job.status] || job.status} · ${nameOf(job.assignee_id)}`
    + (due ? ` · المعاد ${due.toLocaleString("ar-EG", { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" })}${overdue ? " — فات" : ""}` : "")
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
  const groupedJobs={
    doingList: sortJobs(state.jobs.filter(j=>["doing","new"].includes(j.status))),
    teamList: sortJobs(state.jobs.filter(j=>["blocked","done_reported"].includes(j.status))),
    doneList: sortJobs(state.jobs.filter(j=>j.status==="done_verified")),
  };
  for(const [id,jobs] of Object.entries(groupedJobs)) {
    const box=$(id); if(box) box.replaceChildren(...(jobs.length?jobs.map(jobRow):[el("p","مفيش حاجة هنا دلوقتي.")])); 
  }
  renderHomeWorkSummary();
  const q = ($("jobSearch").value || "").trim();
  const list = sortJobs(state.jobs).filter((j) => !q || j.title.includes(q) || (j.brief || "").includes(q));
  $("jobsList").replaceChildren(...(list.length ? list.map(jobRow) : [el("p", "مفيش شغلانات بعد.")]));
  renderPerms(); renderAssigneeOptions();
  renderLiveTaskCard();
  const current = state.jobs.find((j) => j.id === state.selectedJob);
  if (current) renderJobDetail(current);
}

// Shape A: بطاقة مهمة حية فوق المحادثة، تتحدث في مكانها مع كل renderJobs
// من غير رسائل مكررة. «ثبّت/عدّل» بيفتحوا الشغلانة ويركزوا على خانة الرد
// بصياغة جاهزة — القرار بيتسجل هناك، مش بيتنفذ من البطاقة لوحده.
function renderLiveTaskCard() { renderLiveTaskInto($("liveTaskCard")); renderLiveTaskInto($("homeLiveTask")); renderWaitingCard(); }
function renderWaitingCard() {
  const w = waitingJobs(state.jobs), t = $("waitingText");
  if (t) t.textContent = w.length ? `مستني ردك: ${nameOf(w[0].assignee_id)} — ${w[0].title}${w.length>1?` (+${w.length-1} تانيين)`:""}` : "مفيش حاجة مستنية ردك ✓";
}
function renderLiveTaskInto(box) {
  if (!box) return;
  const m = state.jobsReady ? liveTaskModel(state.jobs, state.jobSteps) : null;
  if (!m) { box.hidden = true; box.replaceChildren(); return; }
  box.hidden = false;
  const kicker = el("div", null, "lt-kicker"); kicker.append(el("span", "مهمة حيّة الآن ●", "live-dot"), el("span", m.waiting ? "مستني ردك" : "شغال دلوقتي", "chip"));
  const head = el("h3", "✦ " + m.job.title);
  const meta = el("div", m.statusLabel + " · المسؤول: " + nameOf(m.job.assignee_id)
    + (m.waitingCount > 1 ? ` · وفيه ${m.waitingCount} مستنيين ردك` : "")
    + (m.stale ? " · ساكتة من يوم — مش معناها خلصت" : "")
    + (m.stepsTotal ? ` · خطوات خلصت ${m.stepsDone} من ${m.stepsTotal}` : ""), "lt-meta");
  const kids = [kicker, head, meta];
  if (m.progressPct !== null) {
    const bar = el("div", null, "lt-bar"); const fill = el("i");
    fill.style.width = m.progressPct + "%"; bar.append(fill); kids.push(bar);
  }
  const row = el("div", null, "lt-actions");
  const openWith = async (prefix) => {
    showView("jobs"); await selectJob(m.job.id);
    const ta = $("jobDetail").querySelector("textarea");
    if (ta) { if (prefix) ta.value = prefix; ta.focus(); }
  };
  for (const a of m.actions) {
    const b = el("button", { approve: "ثبّت ✓", edit: "عدّل", verify: "اتحقق منها", open: "افتح الشغلانة" }[a]);
    b.type = "button";
    b.onclick = () => openWith(a === "approve" ? "مثبّت ✓ " : a === "edit" ? "عدّل: " : "");
    row.append(b);
  }
  kids.push(row);
  box.replaceChildren(...kids);
}
function renderPerms() {
  const box = $("permsList"); if (!box) return;
  box.replaceChildren(...state.participants.map((p) => {
    const perm = state.perms.find((x) => x.user_id === p.user_id)
      || { access_level: "read", scope: "assigned", plan_change: "ask" };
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
  const nextStep = state.jobSteps.find((step) => !step.status.startsWith("done"));
  brief.append(el("p", `الخطوة الجاية: ${nextStep ? nextStep.title : "مفيش خطوة مفتوحة"}`
    + (job.due_at ? ` · المعاد: ${new Date(job.due_at).toLocaleString("ar-EG")}` : " · مفيش معاد متحدد")));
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
    const p = el("p");
    let safeUrl = "";
    try {
      const parsed = new URL(f.file_url || "");
      if (parsed.protocol === "https:" && !parsed.username && !parsed.password) {
        safeUrl = parsed.href;
      }
    } catch (_) {}
    if (safeUrl) {
      const a = el("a", f.file_name || safeUrl);
      a.href = safeUrl; a.target = "_blank"; a.rel = "noopener noreferrer";
      p.append(a);
    } else {
      p.append(el("span", f.file_name || f.file_url || "ملف"));
    }
    p.append(el("small", ` — ${nameOf(f.author_id)}`));
    done.append(p);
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
      if (isFile) {
        let parsed;
        try { parsed = new URL(text); } catch (_) { parsed = null; }
        if (!parsed || parsed.protocol !== "https:" ||
            parsed.username || parsed.password) {
          throw new Error("رابط الملف لازم يكون https مباشر وآمن");
        }
      }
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
function renderAssigneeOptions() {
  const sel = $("newJobAssignee"); if (!sel) return;
  const current = sel.value;
  const people = state.participants.filter((p) => !p.disabled);
  sel.replaceChildren(...people.map((p) => {
    const o = el("option", p.display_name); o.value = p.user_id; return o;
  }));
  if (people.some((p) => p.user_id === current)) sel.value = current;
}
$("newJobForm").onsubmit = (e) => {
  e.preventDefault();
  jobAction(async () => {
    const tools = $("newJobTools").value.trim();
    const result = $("newJobBrief").value.trim();
    const source = ($("newJobSource")?.value || "").trim();
    const brief = [tools && `الأدوات: ${tools}`, result && `النتيجة المطلوبة: ${result}`,
      source && `المصدر: ${source}`].filter(Boolean).join("\n");
    const assignee = $("newJobAssignee").value || state.me.user_id;
    const norm=(s)=>String(s||"").trim().replace(/\s+/g," ").toLowerCase();
    const dup=state.jobs.find(j=>norm(j.title)===norm($("newJobTitle").value)&&j.assignee_id===assignee&&!j.status.startsWith("done"));
    if(dup){state.selectedJob=dup.id; alert("الشغلانة دي موجودة أصلًا ومفتوحة، فتحتها لك بدل ما نكررها."); return;}
    const { data, error } = await supabase.from("work_items").insert({
      title: $("newJobTitle").value.trim(), brief,
      created_by: state.me.user_id, assignee_id: assignee }).select("id").single();
    if (error) throw new Error(error.message);
    const steps = $("newJobSteps").value.split("\n").map((s) => s.trim()).filter(Boolean);
    if ($("newJobPilot")?.checked) steps.unshift("تجربة صغيرة الأول على نطاق محدود، وبعد نجاحها بس التعميم");
    if (steps.length) {
      const { error: stepError } = await supabase.from("work_steps").insert(
        steps.map((title, position) => ({ item_id: data.id, title, position, assignee_id: assignee })));
      if (stepError) throw new Error(stepError.message);
    }
    for (const id of ["newJobTitle", "newJobTools", "newJobBrief", "newJobSteps", "newJobSource"]) { const el=$(id); if(el) el.value=""; } if($("newJobPilot")) $("newJobPilot").checked=false;
    state.selectedJob = data.id;
  });
};

// شريط كتابة بيكبر مع النص لحد حد، ويرجع صغير بعد الإرسال
(() => {
  const ta = $("messageText"); if (!ta) return;
  const grow = () => { ta.style.height = "auto"; ta.style.height = Math.min(ta.scrollHeight, 140) + "px"; };
  ta.addEventListener("input", grow);
  $("sendForm")?.addEventListener("submit", () => setTimeout(grow, 50));
})();


// --- قائمة سندك المعتمدة 2026-12-30: حضور/كتابة، تذكيرات، نسخ احتياطي،
// تحديث/دعم، حالات الشاشة (نت/فاضي/خطأ/تحميل)، أرشيف، إعادة إرسال ---
$("retrySendBtn")?.addEventListener("click", () => {
  $("retrySendBtn").hidden = true;
  $("sendForm").requestSubmit(); // نفس client_message_id: الإعادة ما تكررش الرسالة
});
$("archiveToggle")?.addEventListener("click", () => { showArchived = !showArchived; renderMessages(); });
// سندس (Instinct) ما بتردش أوتوماتيك على سندك: الزرار بيجهز الرسالة
// بضغطة واحدة — اللي مكتوب في مكان الكتابة، ولو فاضي آخر رسايل الغرفة —
// ويفتح المشاركة عشان أشرف يختار سندس ويبعت، ولو المشاركة مش متاحة ينسخ.
$("sundusBtn")?.addEventListener("click", async () => {
  const st = $("sundusState");
  const typed = $("messageText")?.value.trim() || "";
  let body = typed;
  if (!body) {
    const recent = state.messages.filter((m) => messageRoom(m.body) === state.room).slice(-5);
    body = recent.map((m) => `${m.author_name}: ${cleanBody(m.body)}`).join("\n");
  }
  if (!body) { if (st) st.textContent = "اكتب الرسالة الأول، أو افتح غرفة فيها رسايل."; $("messageText")?.focus(); return; }
  const text = `يا سندس، دي رسالة من سندك:\n\n${body}\n\nردي عليّا هنا، وأنا هوصل ردك للغرفة.`;
  try {
    if (navigator.share) { await navigator.share({ text }); if (st) st.textContent = "اختار سندس وابعت ✓"; return; }
    throw new Error("no-share");
  } catch (e) {
    if (e?.name === "AbortError") return;
    try { await navigator.clipboard.writeText(text); if (st) st.textContent = "اتنسخت ✓ الصقها عند سندس وابعت."; }
    catch (_) { if (st) st.textContent = "ما عرفتش أنسخ، انسخ الرسالة يدوي."; }
  }
});
function netState() {
  const b = $("netBanner"); if (b) b.hidden = navigator.onLine;
}
window.addEventListener("online", netState);
window.addEventListener("offline", netState);
netState();

// الحضور و«يكتب الآن»: قناة Realtime واحدة، الحضور بالاسم والغرفة،
// والكتابة حدث مؤقت ما بيتخزنش. لو القناة وقعت، الغرفة تكمل عادي.
let presenceChannel = null, typingTimer = null, lastTypingSent = 0;
function startPresence() {
  if (presenceChannel || !state.me) return;
  try {
    presenceChannel = supabase.channel("sanadak-presence", { config: { presence: { key: state.me.display_name } } });
    presenceChannel
      .on("presence", { event: "sync" }, () => {
        const names = Object.values(presenceChannel.presenceState())
          .flat().map((p) => p.name).filter(Boolean);
        const line = $("presenceLine");
        if (line) line.textContent = names.length
          ? `موجود دلوقتي: ${[...new Set(names)].join("، ")}` : "";
      })
      .on("broadcast", { event: "typing" }, ({ payload }) => {
        if (!payload || payload.name === state.me?.display_name || payload.room !== state.room) return;
        const t = $("typing");
        if (t) t.textContent = `${payload.name} يكتب الآن…`;
        clearTimeout(typingTimer);
        typingTimer = setTimeout(() => { if (t) t.textContent = ""; }, 3000);
      })
      .subscribe(async (status) => {
        if (status === "SUBSCRIBED") {
          try { await presenceChannel.track({ name: state.me.display_name, room: state.room }); } catch (_) {}
        }
      });
  } catch (_) { presenceChannel = null; }
}
$("messageText")?.addEventListener("input", () => {
  if (!presenceChannel || !state.me || Date.now() - lastTypingSent < 2000) return;
  lastTypingSent = Date.now();
  presenceChannel.send({ type: "broadcast", event: "typing",
    payload: { name: state.me.display_name, room: state.room } }).catch(() => {});
});
const _origLoadData = loadData;
// (loadData بتتنادى من showApp؛ الحضور يبدأ أول ما الهوية تبقى معروفة)
setInterval(() => { if (state.me && !presenceChannel) startPresence(); }, 3000);

// التقويم والتذكيرات المحلية
const REM_KEY = "sanadak-reminders";
const readReminders = () => { try { return JSON.parse(localStorage.getItem(REM_KEY) || "[]"); } catch (_) { return []; } };
const saveReminders = (r) => { try { localStorage.setItem(REM_KEY, JSON.stringify(r)); } catch (_) {} };
function renderReminders() {
  const box = $("reminderList"); if (!box) return;
  const list = readReminders().sort((a, b) => a.at - b.at);
  box.replaceChildren(...(list.length ? list.map((r) => {
    const row = document.createElement("div"); row.className = "reminder-row" + (r.at <= Date.now() ? " due" : "");
    const txt = document.createElement("span");
    txt.textContent = `${r.at <= Date.now() ? "⏰ فات معاده: " : ""}${r.title} — ${new Date(r.at).toLocaleString("ar-EG", { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" })}`;
    const del = document.createElement("button"); del.type = "button"; del.textContent = "شيل";
    del.onclick = () => { if (!confirmSensitive("شيل التذكير ده؟")) return;
      saveReminders(readReminders().filter((x) => x.id !== r.id)); renderReminders(); };
    row.append(txt, del); return row;
  }) : [Object.assign(document.createElement("p"), { textContent: "مفيش تذكيرات بعد." })]));
}
$("reminderForm")?.addEventListener("submit", (e) => {
  e.preventDefault();
  const title = $("reminderTitle").value.trim();
  const at = new Date($("reminderAt").value).getTime();
  if (!title || !at) return;
  const list = readReminders();
  if (list.some((r) => r.title === title && Math.abs(r.at - at) < 60000)) {
    alert("التذكير ده موجود بنفس المعاد، ما كررناهوش."); return;
  }
  list.push({ id: crypto.randomUUID(), title, at, notified: false });
  saveReminders(list); e.target.reset(); renderReminders();
});
setInterval(() => {
  const list = readReminders(); let changed = false;
  for (const r of list) {
    if (!r.notified && r.at <= Date.now()) {
      r.notified = true; changed = true;
      if ("Notification" in window && Notification.permission === "granted") {
        new Notification("تذكير سندك", { body: r.title, tag: "rem-" + r.id });
      }
      beep();
    }
  }
  if (changed) { saveReminders(list); renderReminders(); }
}, 30000);
renderReminders();

// نسخة احتياطية / تصدير / استرجاع (محلي، من غير أسرار)
$("exportBtn")?.addEventListener("click", () => {
  const data = {
    app: "sanadak", version: APP_VERSION, exported_at: new Date().toISOString(),
    exported_by: state.me?.display_name || "",
    messages: state.messages.map((m) => ({ id: m.id, author: m.author_name, room: messageRoom(m.body), body: cleanBody(m.body), at: m.created_at })),
    jobs: state.jobs, reminders: readReminders(), archived: [...archivedIds()],
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `sanadak-backup-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  const st = $("backupState"); if (st) st.textContent = "نزلت النسخة الاحتياطية ✓ من غير أي مفاتيح سرية.";
});
$("importFile")?.addEventListener("change", async (e) => {
  const file = e.target.files?.[0]; e.target.value = "";
  const st = $("backupState"); if (!file) return;
  try {
    const data = JSON.parse(await file.text());
    if (data.app !== "sanadak") throw new Error("ده مش ملف نسخة سندك");
    if (!confirmSensitive("استرجاع التذكيرات والأرشيف من الملف ده؟ الرسايل والشغل على السيرفر مش هيتغيروا.")) return;
    if (Array.isArray(data.reminders)) saveReminders(data.reminders);
    if (Array.isArray(data.archived)) saveArchived(new Set(data.archived));
    renderReminders(); renderMessages();
    if (st) st.textContent = "اتسترجعت التذكيرات والأرشيف ✓";
  } catch (err) { if (st) st.textContent = `ما اتسترجعش: ${err.message}`; }
});

// تحديثات ودعم
$("updateBtn")?.addEventListener("click", async () => {
  const st = $("versionState");
  if (st) st.textContent = "بنحدّث… جلستك محفوظة.";
  try {
    if ("serviceWorker" in navigator) {
      const regs = await navigator.serviceWorker.getRegistrations();
      await Promise.all(regs.map((r) => r.update().catch(() => {})));
    }
  } catch (_) {}
  location.reload();
});
$("supportBtn")?.addEventListener("click", async () => {
  const info = [
    `سندك إصدار ${APP_VERSION}`,
    `النت: ${navigator.onLine ? "متصل" : "مقطوع"}`,
    `Push: ${pushSupported() ? "مدعوم" : "مش مدعوم في المتصفح ده"}`,
    `إذن التنبيهات: ${"Notification" in window ? Notification.permission : "غير متاح"}`,
    `الغرفة الحالية: ${state.room}`,
    `المتصفح: ${navigator.userAgent}`,
  ].join("\n");
  const st = $("supportState");
  try { await navigator.clipboard.writeText(info); if (st) st.textContent = "اتنسخت معلومات الدعم ✓ من غير أسرار."; }
  catch (_) { if (st) st.textContent = info; }
});
