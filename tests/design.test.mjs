import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const root = new URL("../", import.meta.url);
const index = readFileSync(new URL("index.html", root), "utf8");
const app = readFileSync(new URL("app.js", root), "utf8");
const css = readFileSync(new URL("styles.css", root), "utf8");

for (const label of ["الرئيسية", "الغرف", "شغلي", "المساعدين", "الإعدادات"]) {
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
assert(index.includes("styles.css?v=30"));
assert(index.includes("app.js?v=38"));
assert(!index.includes("اختيار المحررين"), "must not claim an editors' choice badge");
assert(!index.includes("المفتاح على جهازك بس"), "must not claim keys stay only on device");

const ids = [...index.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
assert.equal(new Set(ids).size, ids.length, "duplicate HTML ids");

console.log("design tests: all passed");
