import assert from "node:assert";
import fs from "node:fs";
import {
  cleanDisplayName,
  createRateLimiter,
  escapeIlike,
  isKnownPushEndpoint,
  timingSafeEqual,
  retryableHttpStatus,
  retryDelayMs,
  safeRoomRedirect,
  validatePublicHttpsUrl,
} from "../supabase/functions/_shared/security.ts";

// Redirect allowlist: invite/auth material never rides along.
assert.equal(
  safeRoomRedirect("https://ash4rd0-source.github.io/assistants-room-web/?room=general&invite=x"),
  "https://ash4rd0-source.github.io/assistants-room-web/?room=general",
);
assert.equal(
  safeRoomRedirect("https://evil.example/assistants-room-web/"),
  "https://ash4rd0-source.github.io/assistants-room-web/",
);
assert.equal(
  safeRoomRedirect("https://ash4rd0-source.github.io/other/"),
  "https://ash4rd0-source.github.io/assistants-room-web/",
);

// ilike wildcards are data, not pattern syntax.
assert.equal(escapeIlike("a%b_c\\d"), "a\\%b\\_c\\\\d");
assert.equal(cleanDisplayName("  ياسمين【غرفة】  "), "ياسمين غرفة");

// SSRF: public https only, including ambiguous numeric spellings.
for (const bad of [
  "http://example.com/",
  "https://localhost./",
  "https://foo.localhost/",
  "https://2130706433/",
  "https://0x7f000001/",
  "https://0177.0.0.1/",
  "https://100.64.0.1/",
  "https://[::ffff:127.0.0.1]/",
  "https://[fe80::1]/",
  "https://example.com:8443/",
  "https://user:pass@example.com/",
]) assert.equal(validatePublicHttpsUrl(bad), null, bad);
assert.equal(validatePublicHttpsUrl("https://example.com/hook"), "https://example.com/hook");

// Rate limiter and retry policy.
const limiter = createRateLimiter({ limit: 2, windowMs: 1000 });
assert.equal(limiter.check("a", 0).allowed, true);
assert.equal(limiter.check("a", 100).allowed, true);
assert.equal(limiter.check("a", 200).allowed, false);
assert.equal(limiter.check("a", 1001).allowed, true);
assert.equal(retryableHttpStatus(429), true);
assert.equal(retryableHttpStatus(503), true);
assert.equal(retryableHttpStatus(400), false);
assert.equal(retryDelayMs(1), 500);
assert.equal(retryDelayMs(20), 30000);

// Invite contract is present in the deployed function source.
const roomAdmin = fs.readFileSync(
  new URL("../supabase/functions/room-admin/index.ts", import.meta.url),
  "utf8",
);
assert(roomAdmin.includes("60 * 60_000"), "invite expiry is 60 minutes");
assert(roomAdmin.includes('.is("used_at", null)'), "atomic invite claim");
assert(!roomAdmin.includes("updateUserById"), "claim never resets password");
assert(!roomAdmin.includes("session: session.session"), "claim never returns a session");
assert(roomAdmin.includes("escapeIlike(name)"), "name lookup escapes wildcards");

console.log("security tests: all passed");

assert.equal(isKnownPushEndpoint("https://fcm.googleapis.com/fcm/send/x"), true);
assert.equal(isKnownPushEndpoint("https://updates.push.services.mozilla.com/wpush/v2/x"), true);
assert.equal(isKnownPushEndpoint("https://evil.example.com/push"), false);
assert.equal(timingSafeEqual("secret", "secret"), true);
assert.equal(timingSafeEqual("secret", "secrex"), false);
assert.equal(timingSafeEqual("", ""), false);
