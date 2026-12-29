// Wake-check signal for assistants whose app/browser may be closed.
//
// The assistant's own system-level hook (outside the room app) polls this
// every ~30s with a long random wake token. The response carries NO
// message content and NO account secret: only whether anything is pending
// in their managed inbox and the latest inbox sequence number. The hook
// wakes the assistant only when latest_seq advances past what it last saw
// AND pending > 0, so re-polls never re-wake. Content is then pulled via
// the authenticated inbox_poll and acked after replying.
//
// Only the SHA-256 hash of the token is stored server-side. The token is
// returned exactly once at issue/rotate and can be revoked instantly;
// leaking it reveals only "a message exists", never the message.

export interface WakeTokenRow {
  user_id: string;
  token_hash: string;
  created_at?: string;
  last_used_at?: string | null;
}

export interface WakeStore {
  getByHash(tokenHash: string): Promise<WakeTokenRow | null>;
  getByUser(userId: string): Promise<WakeTokenRow | null>;
  upsert(row: WakeTokenRow): Promise<void>;
  remove(userId: string): Promise<void>;
  touch(userId: string, iso: string): Promise<void>;
  // Pending count + highest sequence ever stored for this user (acked or
  // not), so latest_seq never moves backwards after an ack.
  inboxSignal(userId: string): Promise<{ pending: number; latestSeq: number }>;
}

const TOKEN_RE = /^wake_[A-Za-z0-9_-]{32,128}$/;

export function isWakeToken(raw: unknown): raw is string {
  return typeof raw === "string" && TOKEN_RE.test(raw);
}

export function newWakeToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const b64 = btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  return `wake_${b64}`;
}

export async function hashWakeToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(token));
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Issue (or rotate) the caller's wake token. Any previous token stops
// working immediately because only one hash row exists per user.
export async function issueWakeToken(store: WakeStore, userId: string) {
  const token = newWakeToken();
  await store.upsert({
    user_id: userId,
    token_hash: await hashWakeToken(token),
    created_at: new Date().toISOString(),
    last_used_at: null,
  });
  return { ok: true, wake_token: token, shown_once: true };
}

export async function revokeWakeToken(store: WakeStore, userId: string) {
  await store.remove(userId);
  return { ok: true, revoked: true };
}

export async function wakeStatus(store: WakeStore, userId: string) {
  const row = await store.getByUser(userId);
  return {
    ok: true,
    configured: !!row,
    created_at: row?.created_at || null,
    last_used_at: row?.last_used_at || null,
  };
}

// Unauthenticated check: the token itself is the credential, scoped to a
// content-free signal. Unknown/malformed/revoked tokens all get the same
// null so the response never distinguishes them.
export async function checkWake(
  store: WakeStore,
  rawToken: unknown,
  now: () => number = Date.now,
) {
  if (!isWakeToken(rawToken)) return null;
  const row = await store.getByHash(await hashWakeToken(rawToken));
  if (!row) return null;
  const signal = await store.inboxSignal(row.user_id);
  await store.touch(row.user_id, new Date(now()).toISOString())
    .catch(() => {});
  return {
    ok: true,
    pending: signal.pending,
    latest_seq: signal.latestSeq,
    server_time: new Date(now()).toISOString(),
  };
}
