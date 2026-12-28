// Pure helpers for per-participant webhook delivery (no Deno-only APIs,
// so node can unit-test this file directly).
// A participant (e.g. an assistant with no phone/browser push) registers
// their own HTTPS endpoint; every room message they should receive is
// POSTed there, HMAC-signed with a per-participant secret that only the
// server and that participant know.

import { validatePublicHttpsUrl } from "../_shared/security.ts";

// Returns the normalized URL string, or null when not acceptable.
// SSRF guard: public https only, no credentials, no private/loopback or
// ambiguous numeric hosts, no non-443 ports. Redirects are not followed
// at delivery time either.
export function validateWebhookUrl(raw: unknown): string | null {
  return validatePublicHttpsUrl(raw);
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
