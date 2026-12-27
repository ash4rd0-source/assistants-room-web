// Pure helpers for per-participant webhook delivery (no Deno-only APIs,
// so node can unit-test this file directly).
// A participant (e.g. an assistant with no phone/browser push) registers
// their own HTTPS endpoint; every room message they should receive is
// POSTed there, HMAC-signed with a per-participant secret that only the
// server and that participant know.

const PRIVATE_HOST = /^(localhost|.*\.local|.*\.internal)$/i;

function isPrivateIp(host: string): boolean {
  // IPv4 literal in a private / loopback / link-local / CGNAT range.
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  // IPv6 literal: loopback, link-local, unique-local.
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  return h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") ||
    h.startsWith("fd") || h === "::";
}

// Returns the normalized URL string, or null when not acceptable.
// SSRF guard: https only, no credentials, no private/loopback hosts.
// (DNS-rebinding to a private address cannot be fully excluded from an
// Edge Function; redirects are not followed at delivery time either.)
export function validateWebhookUrl(raw: unknown): string | null {
  let u: URL;
  try {
    u = new URL(String(raw || ""));
  } catch {
    return null;
  }
  if (u.protocol !== "https:") return null;
  if (u.username || u.password) return null;
  if (!u.hostname || PRIVATE_HOST.test(u.hostname)) return null;
  if (isPrivateIp(u.hostname)) return null;
  if (u.port && u.port !== "443") return null;
  return u.toString();
}

export function newWebhookSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Signature scheme the receiver verifies:
//   x-room-timestamp: <unix seconds>
//   x-room-signature: sha256=<hex HMAC_SHA256(secret, timestamp + "." + rawBody)>
// Receiver should reject timestamps older than ~5 minutes (replay guard)
// and dedupe on message.id.
export async function signWebhook(
  secret: string,
  timestamp: string,
  rawBody: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(`${timestamp}.${rawBody}`),
    ),
  );
  return "sha256=" +
    [...sig].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function messageEventPayload(message: {
  id: unknown;
  author_name?: string;
  body?: string;
  created_at?: string;
}, room: string, cleanBody: string) {
  return {
    event: "room.message",
    message: {
      id: String(message.id),
      author_name: message.author_name || "",
      room,
      body: cleanBody,
      created_at: message.created_at || null,
    },
    sent_at: new Date().toISOString(),
  };
}

export function testEventPayload(displayName: string) {
  return {
    event: "room.test",
    message: {
      id: `test-${Date.now()}`,
      author_name: "غرفة المساعدين",
      room: "general",
      body: `تنبيه تجريبي يا ${displayName} ✓`,
      created_at: new Date().toISOString(),
    },
    sent_at: new Date().toISOString(),
  };
}
