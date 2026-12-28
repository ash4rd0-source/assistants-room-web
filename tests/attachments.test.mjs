import assert from "node:assert";
import {
  displayBody, formatAttachment, formatBytes, parseAttachments,
  safeFileName, storageFileName, validAttachment, validatePendingFiles,
  MAX_ATTACHMENT_BYTES,
} from "../attachments-core.js";

let n = 0;
const eq = (a, b, msg) => { assert.deepStrictEqual(a, b, msg); n++; };
const ok = (v, msg) => { assert.ok(v, msg); n++; };

const meta = {
  path: "11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222-photo.jpg",
  name: "صورة التصميم.jpg", type: "image/jpeg", size: 2048,
};
const body = `شوف دي\n${formatAttachment(meta)}`;
const parsed = parseAttachments(body);
eq(parsed.text, "شوف دي");
eq(parsed.attachments, [meta]);
eq(displayBody(body), "شوف دي\n🖼 صورة التصميم.jpg");
eq(displayBody(formatAttachment({ ...meta, name: "تقرير.pdf", type: "application/pdf" })),
  "📎 تقرير.pdf");
eq(parseAttachments("رسالة عادية").attachments, []);
eq(parseAttachments("【مرفق】مش-json").text, "【مرفق】مش-json");

// مسارات/أحجام/أنواع غير صالحة ما تعديش
eq(validAttachment({ ...meta, path: "../secret" }), null);
eq(validAttachment({ ...meta, path: "x/y" }), null);
eq(validAttachment({ ...meta, size: MAX_ATTACHMENT_BYTES + 1 }), null);
eq(validAttachment({ ...meta, type: "text/html;evil" }), null);
assert.throws(() => formatAttachment({ ...meta, path: "x" })); n++;

eq(safeFileName("../../etc/passwd"), "passwd");
ok(storageFileName("صورة التصميم (1).jpg").endsWith(".jpg"), "extension kept");
ok(/^[A-Za-z0-9._-]+$/.test(storageFileName("ملف عربي.pdf")), "storage name ascii");
eq(formatBytes(512), "512 بايت");
ok(formatBytes(2048).includes("ك.ب"));
ok(formatBytes(3 * 1024 * 1024).includes("م.ب"));

eq(validatePendingFiles([{ name: "a.jpg", size: 10 }]), "");
ok(validatePendingFiles([{ name: "big.zip", size: MAX_ATTACHMENT_BYTES + 1 }]).includes("10"));
ok(validatePendingFiles(Array(6).fill({ name: "a", size: 1 })).includes("5"));
ok(validatePendingFiles(
  [{ name: "a", size: 9 * 1024 * 1024 }, { name: "b", size: 9 * 1024 * 1024 },
   { name: "c", size: 9 * 1024 * 1024 }]).includes("25"));

console.log(`attachments ${n}/${n}`);
