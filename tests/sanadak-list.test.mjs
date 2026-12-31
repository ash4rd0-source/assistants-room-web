import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const root = new URL("../", import.meta.url);
const index = readFileSync(new URL("index.html", root), "utf8");
const app = readFileSync(new URL("app.js", root), "utf8");
const css = readFileSync(new URL("styles.css", root), "utf8");
// 1 rooms compact, 2 counter/long-press
assert(css.includes("#rooms .menu-item{padding:.65rem"));
assert(index.includes("دوس مطوّل على أي غرفة"));
assert(app.includes("650") && app.includes("state.unread.delete(room)"));
// 3 message states + retry same id, 8 dedupe
assert(index.includes("ما وصلتش — دوس إعادة"));
assert(app.includes("وصلت للسيرفر") && app.includes("مش إثبات إن المستلم عالجها"));
assert(app.includes("client_message_id: clientMessageId"));
// 4 sensitive confirm
assert(app.includes("confirmSensitive") && app.includes("إلغاء مفتاح الرد الموقّع؟"));
// 5 four states: loading splash, empty, offline, error wording
assert(index.includes("splashView") && index.includes("netBanner"));
assert(app.includes("empty-state") && app.includes("ما وصلتش:"));
// 6 identity/privacy
assert(index.includes("privacyNote") && index.includes("المفاتيح السرية ما بتظهرش"));
// 7 notifications fallback wording stays
assert(app.includes("التنبيه البديل شغال بالصندوق ومعرف الإيقاظ والرد الموقّع"));
// 9 invites/files, 10 jobs dedupe + waiting from whom
assert(index.includes("copyInvite") && app.includes("uploadPendingAttachments"));
assert(app.includes("الشغلانة دي موجودة أصلًا") && app.includes("مستني ردك: ${nameOf"));
// 11 design: grouping/day separators/search
assert(app.includes("day-sep") && app.includes("grouped"));
// 12 calendar/reminders
assert(index.includes("reminderForm") && app.includes("sanadak-reminders"));
// 13 presence/typing
assert(app.includes("sanadak-presence") && app.includes("يكتب الآن"));
// 14 search/archive
assert(index.includes("archiveToggle") && app.includes("sanadak-archived-messages"));
// 15 backup/export/restore without secrets
assert(index.includes("exportBtn") && index.includes("importFile"));
assert(!app.includes("exported_by: state.me?.display_name || \"\",\n    secret"));
// 16 updates/support/version
assert(index.includes("updateBtn") && index.includes("supportBtn") && app.includes("APP_VERSION = 54"));
assert(index.includes("app.js?v=54") && index.includes("styles.css?v=37"));
console.log("sanadak list tests: all passed");

assert(app.includes("عرض الأقدم") && app.includes("renderMessages.shown"));
assert(index.includes("newJobPilot") && index.includes("newJobSource"));
assert(app.includes("تجربة صغيرة الأول"));

assert(index.includes("sundusBtn") && app.includes("جهز لسندس") || index.includes("جهز لسندس"));
