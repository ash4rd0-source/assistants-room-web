// Shared, pure security helpers for Sanadak Edge Functions.
// No Deno-only APIs here so Node can unit-test the exact production logic.

export const ROOM_ORIGIN = "https://ash4rd0-source.github.io";
export const ROOM_BASE = `${ROOM_ORIGIN}/assistants-room-web/`;

const ALLOWED_ORIGINS = new Set([
ROOM_ORIGIN,
"http://localhost:8000",
"http://127.0.0.1:8000",
]);

export function corsHeaders(req: Request): Record<string, string> {
const origin = req.headers.get("origin") || "";
const allowed = ALLOWED_ORIGINS.has(origin)? origin: ROOM_ORIGIN;
return {
"Access-Control-Allow-Origin": allowed,
"Access-Control-Allow-Headers":
"authorization, x-client-info, apikey, content-type, x-webhook-secret",
"Access-Control-Allow-Methods": "POST, OPTIONS",
"Vary": "Origin",
};
}

export function safeRoomRedirect(raw: unknown): string {
try {
const u = new URL(String(raw || ""));
if (u.origin!== ROOM_ORIGIN) return ROOM_BASE;
if (!u.pathname.startsWith("/assistants-room-web")) return ROOM_BASE;
u.username = "";
u.password = "";
u.hash = "";
// Invite tokens and auth fragments must never be carried into a
// server-generated redirect target.
u.searchParams.delete("invite");
u.searchParams.delete("access_token");
u.searchParams.delete("refresh_token");
return u.toString();
} catch {
return ROOM_BASE;
}
}

export function escapeIlike(raw: unknown): string {
return String(raw?? "").replace(/[\\%_]/g, "\\$&");
}

export function cleanDisplayName(raw: unknown): string {
return String(raw?? "")
.replace(/[\u0000-\u001f\u007f\u3010\u3011]/g, " ")
.replace(/\s+/g, " ")
.trim()
.slice(0, 40);
}

function parseIpv4(host: string): number[] | null {
const h = host.replace(/\.$/, "").toLowerCase();
// Browsers/URL parsers normalize most numeric forms, but reject the
// ambiguous decimal/hex/octal single-number forms explicitly.
if (/^(0x[0-9a-f]+|\d+)$/.test(h) &&!h.includes(".")) return [0, 0, 0, 0];
const parts = h.split(".");
if (parts.length!== 4) return null;
const nums = parts.map((p) => {
if (/^0x[0-9a-f]+$/.test(p)) return parseInt(p, 16);
if (/^0[0-7]+$/.test(p) && p.length > 1) return parseInt(p, 8);
if (!/^\d+$/.test(p)) return NaN;
return Number(p);
});
return nums.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)
? nums
: [0, 0, 0, 0];
}

export function isPrivateHost(rawHost: string): boolean {
const host = String(rawHost || "").replace(/^\[|\]$/g, "").replace(/\.$/, "")
.toLowerCase();
if (!host) return true;
if (
host === "localhost" || host.endsWith(".localhost") ||
host.endsWith(".local") || host.endsWith(".internal") ||
host.endsWith(".home") || host.endsWith(".lan")
) return true;

const ipv4 = parseIpv4(host);
if (ipv4) {
const [a, b] = ipv4;
return a === 0 || a === 10 || a === 127 ||
(a === 172 && b >= 16 && b <= 31) ||
(a === 192 && b === 168) ||
(a === 169 && b === 254) ||
(a === 100 && b >= 64 && b <= 127) ||
(a === 192 && b === 0) ||
(a === 198 && (b === 18 || b === 19)) ||
a >= 224;
}

// IPv6 loopback, unspecified, link-local, unique-local, multicast,
// documentation and IPv4-mapped private forms.
if (host.includes(":")) {
const h = host.split("%")[0];
if (h === "::" || h === "::1") return true;
if (/^fe[89ab][0-9a-f]:/.test(h) || /^f[cd]/.test(h) || /^ff/.test(h)) return true;
if (h.startsWith("2001:db8:")) return true;
const mapped = h.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
if (mapped) return isPrivateHost(mapped[1]);
const mappedHex = h.match(/::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
if (mappedHex) {
const hi = parseInt(mappedHex[1], 16), lo = parseInt(mappedHex[2], 16);
return isPrivateHost(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
}
return false;
}
return false;
}

// Public HTTPS only. This is an SSRF boundary, not a general URL cleaner:
// credentials, non-443 ports, private hosts and ambiguous IP spellings fail.
export function validatePublicHttpsUrl(raw: unknown): string | null {
let u: URL;
try {
u = new URL(String(raw || "").trim());
} catch {
return null;
}
if (u.protocol!== "https:" || u.username || u.password) return null;
if (!u.hostname || isPrivateHost(u.hostname)) return null;
if (u.port && u.port!== "443") return null;
return u.toString();
}

export function isHttpsUrl(raw: unknown): boolean {
return validatePublicHttpsUrl(raw)!== null;
}

export type RateDecision = { allowed: boolean; retryAfterMs: number};

// Small in-isolate limiter for unauthenticated invite claims and other
// abuse-prone actions. Durable limits belong in Postgres; this still stops
// the common burst against one warm Edge Function isolate.
export function createRateLimiter(opts: {
limit: number;
windowMs: number;
maxKeys?: number;
}) {
const buckets = new Map<string, number[]>();
const maxKeys = opts.maxKeys || 5000;
return {
check(key: string, now = Date.now()): RateDecision {
const cleanKey = String(key || "unknown").slice(0, 200);
const recent = (buckets.get(cleanKey) || [])
.filter((t) => now - t < opts.windowMs);
if (recent.length >= opts.limit) {
buckets.set(cleanKey, recent);
return {
allowed: false,
retryAfterMs: Math.max(1, opts.windowMs - (now - recent[0])),
};
}
recent.push(now);
buckets.set(cleanKey, recent);
if (buckets.size > maxKeys) {
for (const [k, times] of buckets) {
if (!times.some((t) => now - t < opts.windowMs)) buckets.delete(k);
if (buckets.size <= maxKeys) break;
}
}
return { allowed: true, retryAfterMs: 0};
},
};
}

export function retryableHttpStatus(status: number): boolean {
return status === 408 || status === 425 || status === 429 || status >= 500;
}

export function retryDelayMs(attempt: number): number {
// attempt is 1-based for the retry about to happen.
return Math.min(30_000, 500 * 2 ** Math.max(0, attempt - 1));
}


export function timingSafeEqual(a: string, b: string): boolean {
  const left = new TextEncoder().encode(a || "");
  const right = new TextEncoder().encode(b || "");
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) {
    diff |= (left[i] || 0) ^ (right[i] || 0);
  }
  return diff === 0 && left.length > 0;
}

const PUSH_HOST_SUFFIXES = [
  "fcm.googleapis.com",
  "android.googleapis.com",
  ".push.services.mozilla.com",
  "web.push.apple.com",
  ".notify.windows.com",
];

export function isKnownPushEndpoint(raw: unknown): boolean {
  const url = validatePublicHttpsUrl(raw);
  if (!url) return false;
  const host = new URL(url).hostname.toLowerCase();
  return PUSH_HOST_SUFFIXES.some((suffix) =>
    suffix.startsWith(".") ? host.endsWith(suffix) : host === suffix
  );
}
