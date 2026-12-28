import assert from "node:assert";
import fs from "node:fs";
import {
  classifyAiBridgeResponse,
  emptyChannel,
  isDuplicateError,
  notificationRetryable,
} from "../supabase/functions/send-push/delivery-core.ts";

// The exact production symptom: ai-bridge NOT_FOUND must stay inside
// channels.ai_bridge and never become the notification's top-level code.
assert.deepEqual(
  classifyAiBridgeResponse(404, { code: "NOT_FOUND" }),
  { status: "failed", reason: "ai_bridge_not_deployed", http_status: 404 },
);
assert.equal(classifyAiBridgeResponse(401, {}).reason, "ai_bridge_unauthorized");
assert.equal(classifyAiBridgeResponse(200, null).reason, "ai_bridge_invalid_response");
assert.deepEqual(
  classifyAiBridgeResponse(200, {
    ai_replies: 1,
    results: [{ name: "شات", status: "sent", secret: "must-not-pass" }],
    code: "must-not-pass",
  }),
  { status: "ok", ai_replies: 1, results: [{ name: "شات", status: "sent" }] },
);

assert.equal(isDuplicateError({ code: "23505" }), true);
assert.equal(isDuplicateError({ message: "duplicate key value" }), true);
assert.equal(isDuplicateError({ code: "08006", message: "connection failure" }), false);

const channel = emptyChannel({ eligible: 2 });
assert.equal(channel.failed, 0);
assert.deepEqual(channel.errors, {});
assert.equal(notificationRetryable({ webhook: { errors: { http_503: 1 } } }), true);
assert.equal(notificationRetryable({ webhook: { errors: { http_400: 1 } } }), false);
assert.equal(notificationRetryable({ inbox: { retryable: true, errors: {} } }), true);

// Orchestration contract in source: settled channels, no raw AI spread,
// duplicate notify still recovers webhook/inbox, AI is gated.
const sendPush = fs.readFileSync(
  new URL("../supabase/functions/send-push/index.ts", import.meta.url),
  "utf8",
);
assert(sendPush.includes("Promise.allSettled"));
assert(sendPush.includes('Deno.env.get("AI_BRIDGE_ENABLED")'));
assert(sendPush.includes("channels: {") || sendPush.includes("const channels = {"));
assert(!sendPush.includes("...ai }"), "AI response is never spread raw");
assert(sendPush.includes('reason: "no_endpoints"'));
assert(sendPush.includes("already_notified"));
assert(sendPush.includes("webhook_claim_failed"));

console.log("delivery tests: all passed");
