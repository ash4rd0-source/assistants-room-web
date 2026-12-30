import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const root = new URL("../", import.meta.url);
const index = readFileSync(new URL("index.html", root), "utf8");
const app = readFileSync(new URL("app.js", root), "utf8");
const css = readFileSync(new URL("styles.css", root), "utf8");

for (const label of ["الرئيسية", "الغرف", "شغلي", "الإعدادات"]) {
  assert(index.includes(`<span>${label}</span>`), `missing bottom nav ${label}`);
}
for (const id of ["homeGreeting", "homeAssistants", "homeWorkSummary", "peopleView", "peopleList", "roomAvatars", "composerAudience", "doingList", "teamList", "doneList"]) {
  assert(index.includes(`id="${id}"`), `missing #${id}`);
}
for (const text of ["عامة · الكل شايف", "الغرف الخاصة", "مستني ردك", "شغل جاري", "فريق", "خلص"]) {
  assert(index.includes(text), `missing visible label ${text}`);
}
for (const token of ["renderDesignHome", "assistantChip", "roleLabel", "حوّل لمهمة", "رسائل جديدة", "عرض الكل", "private-room", "@ الكل", "renderHomeWorkSummary"]) {
  assert(app.includes(token), `missing behavior ${token}`);
}
for (const token of [".home-hero", ".assistant-strip", ".room-cards", ".work-stats", ".person-card", ".avatar-stack", ".role-chip", ".composer-audience", "#chatView.private-room", "min-height:60px"]) {
  assert(css.includes(token), `missing style ${token}`);
}
assert(index.includes("styles.css?v=35"));
assert(index.includes("app.js?v=52"));

// Yasmin review 2026-12-29: her violet bubble must stay light/comfortable
// (identity kept, contrast kept), in light and dark themes.
assert(!css.includes("linear-gradient(135deg,#4C1D95,#6D4AC8)"), "dark violet mine bubble must be gone");
assert(css.includes('.msg[data-author="ياسمين"]{background:linear-gradient(135deg,#F5F0FF,#EDE9FE)'), "Yasmin light bubble missing");
assert(css.includes("html[data-theme=\"dark\"] .msg-row.mine .msg{background:linear-gradient(135deg,#3B2A63,#463372)"), "dark-theme mine bubble missing");
const lum = (hex) => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
};
const contrast = (a, b) => {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};
for (const bg of ["#EDE9FE", "#DDD6FE"]) assert(contrast("#2E1065", bg) >= 7, `mine text contrast on ${bg}`);
for (const bg of ["#3B2A63", "#463372"]) assert(contrast("#F5F2FF", bg) >= 7, `dark mine text contrast on ${bg}`);

// Yasmin review 2026-12-29: bottom-nav active shape must not cover the label.
assert(!/#bottomNav button\.active\{[^}]*border-radius:999px/.test(css), "active nav pill covers its label");
// Yasmin review 2026-12-29 (2): active nav is a small circle around the
// icon only, label fully visible under it; her bubble light with violet
// edge/name, dark violet only for the send button and avatar ring.
assert(css.includes("#bottomNav button.active{background:transparent;color:var(--violet);box-shadow:none}"), "active nav must not be a filled pill over the label");
assert(css.includes("#bottomNav .nav-ico{width:36px;height:36px"), "small nav circle missing");
assert(css.includes("#bottomNav button.active .nav-ico{background:linear-gradient(135deg,var(--violet),#4338CA)"), "active nav icon circle missing");
assert(css.includes('.msg[data-author="ياسمين"],.msg-row.mine .msg[data-author="ياسمين"]{background:linear-gradient(135deg,#FAF7FF,#F3EFFF)!important'), "Yasmin light bubble (mine too) missing");
assert(css.includes('.msg[data-author="ياسمين"] .who{color:#7C3AED!important}'), "Yasmin violet name missing");
assert(css.includes("border-inline-start:4px solid #8B5CF6"), "Yasmin bubble edge missing");
assert(app.includes('m.author_name === "ياسمين" ? "#6D28D9"'), "dark violet avatar ring missing");
assert(app.includes("PERSON_PHOTO_ATTACHMENTS"), "Yasmin avatar attachment fallback missing");
assert(app.includes('name: "yasmin-face-512.jpg", type: "image/jpeg", size: 34764'), "Yasmin square 512 avatar attachment missing");
assert(!app.includes('PERSON_PHOTOS = {"ياسمين"'), "Yasmin photo must not be embedded publicly");
assert(css.includes("#bottomNav button>span:not(.nav-ico):not(.nav-badge){display:block;max-width:100%;white-space:nowrap;line-height:1.35}"), "nav label rule missing");
assert(css.includes("@media(max-width:380px){#bottomNav button{font-size:11.5px"), "small-phone nav rule missing");
assert(css.includes(":root{--nav-h:78px}"), "nav height must fit icon + full label");
assert(!index.includes("اختيار المحررين"), "must not claim an editors' choice badge");
assert(!index.includes("المفتاح على جهازك بس"), "must not claim keys stay only on device");

const ids = [...index.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
assert.equal(new Set(ids).size, ids.length, "duplicate HTML ids");

// Yasmin 2026-12-29 design diffs: 4-item nav, no extra green banner,
// gradient profile card in settings, her photo (attachment) everywhere.
assert.equal((index.match(/data-nav=/g) || []).length, 4, "bottom nav must have exactly 4 items");
assert(!index.includes('data-nav="people"'), "people must not be a bottom-nav item");
assert(css.includes("#bottomNav{grid-template-columns:repeat(4,1fr)}"), "4-column nav missing");
assert(!index.includes("updateMark"), "extra green banner must be removed from home");
assert(index.includes('class="profile-card"') && index.includes('id="profileName"'), "gradient profile card missing in settings");
assert(css.includes(".profile-card{display:flex") && css.includes("linear-gradient(120deg,#EDE9FE,#CCFBF1"), "profile card gradient missing");
assert(app.includes('$("profileName")') && app.includes("roleLabel(state.me.display_name)"), "profile name/role fill missing");
assert(app.includes('querySelectorAll(".stack-avatar[title]")'), "chat-header avatar refresh missing");

console.log("design tests: all passed");

// Wake token is generated locally by the assistant and registered by hash
// only: the browser must never issue, show, or copy it.
assert(index.includes('id="wakeInfoBtn"'), "wake info button missing");
assert(!index.includes("wakeIssueBtn"), "wake issue button must be gone");
assert(index.includes("بيولّد المعرف عنده ويسجّل بصمته بس"), "local-generation wording missing");
assert(!app.includes("wake_issue"), "browser must not call wake_issue");
assert(app.includes('pushCall("wake_status")'), "wake status check missing");

// Wake hash registration from the browser session (assistant session may
// not be available outside the browser): paste fingerprint only.
assert(index.includes('id="wakeRegisterForm"'), "wake register form missing");
assert(index.includes('id="wakeHash"'), "wake hash input missing");
assert(index.includes("سجل البصمة"), "wake register button missing");
assert(index.includes("البصمة آمنة للنقل واللصق هنا، أما المعرف نفسه فلا"), "hash-vs-token safety wording missing");
assert(app.includes('pushCall("wake_register", { token_hash: hash })'), "wake_register call missing");
assert(app.includes("/^[0-9a-f]{64}$/"), "wake hash format validation missing");
assert(app.includes("اتسجلت البصمة ✓"), "wake register success message missing");
assert(app.includes("ما اتسجلتش البصمة:"), "wake register error message missing");

// Yasmin 2026-12-29 (entry + lighter UI): light direct entry, no heavy
// splash, no duplicated home menu / rooms strip, square face photo
// everywhere, last room + reading place restored, «يوصلها» for Yasmin.
assert(!index.includes("splash-rings") && !index.includes("splash-pill"), "heavy splash must be gone");
assert(index.includes('id="splashView"') && index.includes("دخلة خفيفة مباشرة"), "light splash missing");
assert(!index.includes('aria-label="القائمة الرئيسية"'), "home menu duplicating bottom nav must be gone");
assert(index.includes('id="adminMenu"'), "owner admin entry must stay");
assert(!index.includes('id="roomsAssistants"'), "rooms assistant circles duplicating room rows must be gone");
assert(css.includes(".avatar,.room-avatar,.stack-avatar{border-radius:30%;aspect-ratio:1}"), "square avatar missing");
assert(css.includes("object-position:center 20%"), "face-centred square crop missing");
assert(css.includes(".top{min-height:44px"), "thin top bar missing");
assert(css.includes(".room-card{min-height:108px"), "smaller room cards missing");
assert(app.includes("sanadak-last-place") && app.includes("saveReadingPlace") && app.includes("pendingScroll"), "last room/reading restore missing");
assert(app.includes('reachesPronoun') && app.includes('"يوصلها"'), "يوصلها pronoun fix missing");
assert(!app.includes("الرد هنا يوصله مباشرة"), "masculine pronoun for Yasmin must be gone");
