// مرفقات سندك: الصور والملفات بتتخزن في bucket خاص على السيرفر،
// والرسالة نفسها شايلة سطر بيانات صغير لكل مرفق (مسار/اسم/نوع/حجم)
// من غير رابط عام. التنزيل والمعاينة برابط مؤقت من السيرفر بعد التحقق
// إن اللي بيطلب مشارك في الغرفة اللي فيها الرسالة.
export const ATTACHMENT_MARKER = "【مرفق】";
export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
export const MAX_ATTACHMENTS_PER_MESSAGE = 5;
export const MAX_ATTACHMENTS_TOTAL_BYTES = 25 * 1024 * 1024;

const PATH_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[A-Za-z0-9._-]{1,120}$/i;

export function safeFileName(name = "") {
  const base = String(name).split(/[\\/]/).pop().trim().slice(0, 180) || "file";
  return base.replace(/[\u0000-\u001f\u007f]/g, "").trim() || "file";
}

export function storageFileName(name = "") {
  const safe = safeFileName(name)
    .normalize("NFKD")
    .replace(/[^\w.-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^[.-]+|[.-]+$/g, "")
    .slice(-100);
  return safe || "file";
}

export function validAttachment(meta) {
  if (!meta || typeof meta !== "object") return null;
  const path = String(meta.path || "");
  const name = safeFileName(meta.name || "");
  const type = String(meta.type || "application/octet-stream").slice(0, 120);
  const size = Number(meta.size);
  if (!PATH_RE.test(path) || !Number.isFinite(size) || size < 0 ||
      size > MAX_ATTACHMENT_BYTES) return null;
  if (!/^[\w.+-]+\/[\w.+-]+$/.test(type)) return null;
  return { path, name, type, size: Math.round(size) };
}

export function formatAttachment(meta) {
  const valid = validAttachment(meta);
  if (!valid) throw new Error("بيانات المرفق غير صالحة");
  return ATTACHMENT_MARKER + JSON.stringify(valid);
}

export function parseAttachments(body = "") {
  const attachments = [];
  const textLines = [];
  for (const line of String(body).split("\n")) {
    if (line.startsWith(ATTACHMENT_MARKER)) {
      try {
        const valid = validAttachment(JSON.parse(line.slice(ATTACHMENT_MARKER.length)));
        if (valid) { attachments.push(valid); continue; }
      } catch (_) { /* سطر تالف: يتعامل كنص عادي */ }
    }
    textLines.push(line);
  }
  return { text: textLines.join("\n").trim(), attachments };
}

export function displayBody(body = "") {
  const { text, attachments } = parseAttachments(body);
  const labels = attachments.map((a) => `${a.type.startsWith("image/") ? "🖼" : "📎"} ${a.name}`);
  return [text, ...labels].filter(Boolean).join("\n");
}

export function formatBytes(bytes = 0) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} بايت`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} ك.ب`;
  return `${(n / (1024 * 1024)).toFixed(n < 10 * 1024 * 1024 ? 1 : 0)} م.ب`;
}

export function validatePendingFiles(files, existing = []) {
  const all = [...existing, ...files];
  if (all.length > MAX_ATTACHMENTS_PER_MESSAGE) {
    return `أقصى عدد ${MAX_ATTACHMENTS_PER_MESSAGE} مرفقات في الرسالة الواحدة.`;
  }
  for (const file of files) {
    if (!file || !Number.isFinite(file.size) || file.size < 0) return "في ملف غير صالح.";
    if (file.size > MAX_ATTACHMENT_BYTES) {
      return `«${safeFileName(file.name)}» أكبر من 10 م.ب.`;
    }
  }
  const total = all.reduce((sum, f) => sum + (Number(f.size) || 0), 0);
  if (total > MAX_ATTACHMENTS_TOTAL_BYTES) return "مجموع المرفقات أكبر من 25 م.ب.";
  return "";
}
