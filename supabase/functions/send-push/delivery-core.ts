// Pure delivery-result logic for Sanadak notifications.
// The important contract: one channel's failure never rewrites another
// channel's result, and an external bridge response is never spread into
// the top-level notification result.

export function isDuplicateError(error: any): boolean {
  return error?.code === "23505" ||
    /duplicate key|unique constraint/i.test(String(error?.message || ""));
}

export function emptyChannel(extra: Record<string, unknown> = {}) {
  return {
    eligible: 0,
    configured: 0,
    attempted: 0,
    sent: 0,
    stored: 0,
    failed: 0,
    removed: 0,
    skipped_duplicate: 0,
    errors: {} as Record<string, number>,
    ...extra,
  };
}

export function addError(channel: any, code: string) {
  const safe = String(code || "unknown_error").slice(0, 80);
  channel.errors[safe] = (channel.errors[safe] || 0) + 1;
}

export function classifyAiBridgeResponse(status: number, body: any) {
  if (status === 404 || body?.code === "NOT_FOUND") {
    return { status: "failed", reason: "ai_bridge_not_deployed", http_status: status };
  }
  if (status === 401 || status === 403) {
    return { status: "failed", reason: "ai_bridge_unauthorized", http_status: status };
  }
  if (status < 200 || status >= 300) {
    return { status: "failed", reason: `ai_bridge_http_${status}`, http_status: status };
  }
  if (!body || typeof body !== "object") {
    return { status: "failed", reason: "ai_bridge_invalid_response", http_status: status };
  }
  return {
    status: "ok",
    ai_replies: Number(body.ai_replies || 0),
    results: Array.isArray(body.results)
      ? body.results.slice(0, 20).map((r: any) => ({
        name: String(r?.name || "").slice(0, 40),
        status: String(r?.status || r?.skipped || "").slice(0, 40),
      }))
      : [],
  };
}

export function notificationRetryable(channels: Record<string, any>): boolean {
  return Object.values(channels).some((channel: any) =>
    channel?.retryable === true ||
    Object.keys(channel?.errors || {}).some((code) =>
      /timeout|network|http_408|http_425|http_429|http_5\d\d|query_failed|store_failed/.test(code)
    )
  );
}
