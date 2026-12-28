// Pure provider logic for the AI bridge: request building + reply parsing
// for ChatGPT (OpenAI), Gemini, Claude (Anthropic), and any
// OpenAI-compatible endpoint. No secrets, no network here — index.ts does
// the fetch with the owner's key, which lives service-role-only in
// public.ai_connectors and is never returned to any client.

export type Provider = "openai" | "gemini" | "anthropic" | "openai_compatible";
export type TriggerMode = "mention" | "room" | "all";

export const PROVIDERS: Record<Provider, { label: string; defaultModel: string }> = {
  openai: { label: "ChatGPT (OpenAI)", defaultModel: "gpt-4o-mini" },
  gemini: { label: "Gemini (Google)", defaultModel: "gemini-2.0-flash" },
  anthropic: { label: "Claude (Anthropic)", defaultModel: "claude-3-5-haiku-latest" },
  openai_compatible: { label: "متوافق مع OpenAI", defaultModel: "" },
};

export function isProvider(v: unknown): v is Provider {
  return v === "openai" || v === "gemini" || v === "anthropic" ||
    v === "openai_compatible";
}

// Only public https base URLs for compatible endpoints (SSRF guard: no
// localhost / private ranges / credentials in URL).
export function validateBaseUrl(raw: unknown): string | null {
  const s = String(raw || "").trim().replace(/\/+$/, "");
  if (!s) return null;
  let u: URL;
  try { u = new URL(s); } catch { return null; }
  if (u.protocol !== "https:" || u.username || u.password) return null;
  const host = u.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".local") ||
      /^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host) || host === "::1") return null;
  return s;
}

export const roomOf = (body = "") =>
  body.match(/^【غرفة ([^】]+)】\s*/)?.[1] ?? "general";
export const cleanBody = (body = "") => body
  .replace(/^【غرفة [^】]+】\s*/, "")
  .split("\n")
  .map((line) => {
    if (!line.startsWith("【مرفق】")) return line;
    try {
      const meta = JSON.parse(line.slice("【مرفق】".length));
      return `${String(meta.type || "").startsWith("image/") ? "🖼" : "📎"} ${String(meta.name || "مرفق").slice(0, 180)}`;
    } catch (_) { return "📎 مرفق"; }
  })
  .join("\n").trim();

// Should this connector wake for this message?
// - never for its own messages, never for another AI connector's messages
//   (loop guard; caller passes the set of AI author names)
// - private room of this assistant: always
// - general: mention (@الاسم or الاسم at start / after يا) in mention
//   mode, everything in all mode, nothing in room mode
// - someone else's private room: never
export function shouldReply(opts: {
  assistantName: string;
  authorName: string;
  body: string;
  triggerMode: TriggerMode;
  aiAuthorNames?: string[];
}): boolean {
  const { assistantName, authorName, triggerMode } = opts;
  if (!assistantName || authorName === assistantName) return false;
  if ((opts.aiAuthorNames || []).includes(authorName)) return false;
  const room = roomOf(opts.body || "");
  if (room !== "general") return room === assistantName;
  if (triggerMode === "all") return true;
  if (triggerMode === "room") return false;
  const text = cleanBody(opts.body || "");
  const esc = assistantName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(^|\\s|@|يا\\s*)@?${esc}(\\s|:|،|,|$)`, "u").test(text);
}

export type ChatTurn = { role: "user" | "assistant"; content: string };

// Build the provider HTTP request (url, headers, JSON body). The API key
// is passed in by index.ts from the service-role table; it is placed only
// in the provider's own auth header, never in the body we might log.
export function buildRequest(opts: {
  provider: Provider;
  model: string;
  apiKey: string;
  baseUrl?: string | null;
  system: string;
  turns: ChatTurn[];
  maxTokens?: number;
}): { url: string; headers: Record<string, string>; body: unknown } {
  const maxTokens = Math.min(Math.max(opts.maxTokens || 800, 64), 4000);
  if (opts.provider === "gemini") {
    const model = encodeURIComponent(opts.model);
    return {
      url: `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": opts.apiKey,
      },
      body: {
        systemInstruction: { parts: [{ text: opts.system }] },
        contents: opts.turns.map((t) => ({
          role: t.role === "assistant" ? "model" : "user",
          parts: [{ text: t.content }],
        })),
        generationConfig: { maxOutputTokens: maxTokens },
      },
    };
  }
  if (opts.provider === "anthropic") {
    return {
      url: "https://api.anthropic.com/v1/messages",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": opts.apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: {
        model: opts.model,
        max_tokens: maxTokens,
        system: opts.system,
        messages: opts.turns,
      },
    };
  }
  const base = opts.provider === "openai"
    ? "https://api.openai.com/v1"
    : String(opts.baseUrl || "").replace(/\/+$/, "");
  return {
    url: `${base}/chat/completions`,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${opts.apiKey}`,
    },
    body: {
      model: opts.model,
      max_tokens: maxTokens,
      messages: [{ role: "system", content: opts.system }, ...opts.turns],
    },
  };
}

// Extract reply text from a provider JSON response; "" when shape is off.
export function parseReply(provider: Provider, data: any): string {
  if (!data || typeof data !== "object") return "";
  if (provider === "gemini") {
    const parts = data.candidates?.[0]?.content?.parts;
    if (!Array.isArray(parts)) return "";
    return parts.map((p: any) => String(p?.text || "")).join("").trim();
  }
  if (provider === "anthropic") {
    if (!Array.isArray(data.content)) return "";
    return data.content
      .filter((c: any) => c?.type === "text")
      .map((c: any) => String(c.text || "")).join("").trim();
  }
  return String(data.choices?.[0]?.message?.content || "").trim();
}

// Key-validation request (models list) — proves the key works without
// posting a message or spending generation tokens where avoidable.
export function buildKeyCheck(opts: {
  provider: Provider; apiKey: string; baseUrl?: string | null;
}): { url: string; headers: Record<string, string> } {
  if (opts.provider === "gemini") {
    return {
      url: "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1",
      headers: { "x-goog-api-key": opts.apiKey },
    };
  }
  if (opts.provider === "anthropic") {
    return {
      url: "https://api.anthropic.com/v1/models?limit=1",
      headers: { "x-api-key": opts.apiKey, "anthropic-version": "2023-06-01" },
    };
  }
  const base = opts.provider === "openai"
    ? "https://api.openai.com/v1"
    : String(opts.baseUrl || "").replace(/\/+$/, "");
  return { url: `${base}/models`, headers: { Authorization: `Bearer ${opts.apiKey}` } };
}

export function defaultSystemPrompt(name: string): string {
  return `أنت ${name}، مساعد ذكاء اصطناعي في «غرفة المساعدين» الخاصة بأشرف. ` +
    `رد بالعربية (مصرية بسيطة لو الكلام مصري)، باختصار ووضوح، وباسمك أنت فقط. ` +
    `ما تدّعيش إنك نفذت حاجة بره الغرفة، ولو مش متأكد قول إنك مش متأكد.`;
}
