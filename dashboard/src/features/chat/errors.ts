// Pure error parser & formatter for chat banners, model-failure messages, and tool errors.
// Strips raw LiteLLM prefixes, JSON envelopes, and provider doc URLs from the headline/summary
// while preserving the exact raw text for collapsible technical details and copy-to-clipboard.

export interface FormattedChatError {
  headline: string;
  summary: string;
  detail: string;
  hasTechnical: boolean;
  isModelFailure: boolean;
}

const MODEL_FAILURE_ITALIC_RE = /^_The model call failed:\s*([\s\S]+)_$/;
const MODEL_FAILURE_PLAIN_RE = /^The model call failed:\s*([\s\S]+)$/;
const LITELLM_PREFIX_RE = /^(?:litellm\.[A-Za-z0-9_]+:\s*)+/i;
const PROVIDER_EXC_RE = /^(?:[A-Za-z0-9_]+Exception\s*[-:]\s*)+/;
const URL_RE = /https?:\/\/[^\s<>)"'\]}]+/gi;
const TRACEBACK_SPLIT_RE = /\n\s*(?:Traceback \(most recent call last\)|Stack trace|Received Model Group|LiteLLM Retried)/i;

/** Extract the inner failure string when an assistant message was written by error_status(). */
export function detectModelFailureMessage(content: string): string | null {
  const trimmed = content.trim();
  const italic = MODEL_FAILURE_ITALIC_RE.exec(trimmed);
  if (italic && italic[1]) return italic[1].trim();
  const plain = MODEL_FAILURE_PLAIN_RE.exec(trimmed);
  if (plain && plain[1]) return plain[1].trim();
  return null;
}

function tryExtractJsonErrorMessage(text: string): string | null {
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  const slice = text.slice(start, end + 1);
  try {
    const parsed: unknown = JSON.parse(slice);
    if (!parsed || typeof parsed !== "object") return null;
    const rec = parsed as Record<string, unknown>;
    if (typeof rec.message === "string" && rec.message.trim()) return rec.message.trim();
    if (typeof rec.detail === "string" && rec.detail.trim()) return rec.detail.trim();
    const inner = rec.error;
    if (typeof inner === "string" && inner.trim()) return inner.trim();
    if (inner && typeof inner === "object") {
      const innerRec = inner as Record<string, unknown>;
      if (typeof innerRec.message === "string" && innerRec.message.trim()) return innerRec.message.trim();
      if (typeof innerRec.type === "string" && innerRec.type.trim()) return innerRec.type.trim();
    }
  } catch {
    // Non-JSON braced fragment; fall through to text cleanup.
  }
  return null;
}

function truncate(text: string, maxLen: number): string {
  const clean = text.trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen - 1).trimEnd()}…`;
}

/** Strip LiteLLM wrapper prefixes, tracebacks, raw URLs, and extra whitespace for compact display. */
export function cleanRawErrorText(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const beforeTrace = trimmed.split(TRACEBACK_SPLIT_RE)[0] ?? trimmed;
  const jsonMsg = tryExtractJsonErrorMessage(beforeTrace);
  const candidate = jsonMsg ?? beforeTrace;
  const cleaned = candidate
    .replace(LITELLM_PREFIX_RE, "")
    .replace(PROVIDER_EXC_RE, "")
    .replace(URL_RE, "")
    .replace(/\s*\(\s*\)/g, "")
    .replace(/[-–—:]\s*$/g, "")
    .replace(/\s+/g, " ")
    .trim();
  return truncate(cleaned || trimmed.replace(URL_RE, "").replace(/\s+/g, " ").trim(), 180);
}

interface ErrorPattern {
  test: RegExp;
  headline: string;
  summary: string;
}

const KNOWN_PATTERNS: ErrorPattern[] = [
  {
    test: /\b(?:429|rate[_ -]?limit|too many requests|throttl)/i,
    headline: "Rate limit reached",
    summary: "The model provider is temporarily throttling requests. Wait a moment and retry.",
  },
  {
    test: /\b(?:insufficient_quota|budget(?:ed| limit)?|credit(?:s)?\s+(?:exhausted|balance|limit)|payment required|402)\b/i,
    headline: "Model budget exhausted",
    summary: "The configured budget or provider credit limit has been reached. Check Models settings or switch models.",
  },
  {
    test: /\b(?:timeout|timed out|apitimeouterror|readtimeout|deadline exceeded|504)\b/i,
    headline: "Request timed out",
    summary: "The model provider took too long to respond. Retry to continue from the last checkpoint.",
  },
  {
    test: /\b(?:401|403|invalid[_ -]?api[_ -]?key|authentication|unauthorized|forbidden|permission denied|api key)\b/i,
    headline: "Provider authentication failed",
    summary: "The model provider rejected the configured credentials. Check Models settings or switch models.",
  },
  {
    test: /\b(?:context[_ -]?length|maximum context|prompt is too long|too many tokens|token limit)\b/i,
    headline: "Context limit exceeded",
    summary: "This conversation exceeded the model's context window. Compact the session or switch to a larger-context model.",
  },
  {
    test: /\b(?:does not support (?:image|vision)|image input.*not supported|multimodal.*not supported)\b/i,
    headline: "Model does not support images",
    summary: "Remove attached images or switch to a vision-capable model.",
  },
  {
    test: /\b(?:502|503|serviceunavailable|badgateway|connection(?:error| reset| refused)|bad gateway|overloaded|midstreamfallback)/i,
    headline: "Provider temporarily unavailable",
    summary: "Could not complete the call to the model provider. Retry in a moment or switch models.",
  },
  {
    test: /\b(?:model[_ -]?not[_ -]?found|does not exist|not found|unknown model|404)\b/i,
    headline: "Model unavailable",
    summary: "The selected model could not be found. Pick another approved model in the composer.",
  },
];

function looksTechnical(raw: string, summary: string): boolean {
  if (!raw) return false;
  if (raw.length > 140) return true;
  if (raw.includes("\n")) return true;
  if (/https?:\/\//i.test(raw)) return true;
  if (/litellm\.|exception|traceback|\{["']/i.test(raw)) return true;
  return raw !== summary && raw.length > summary.length + 12;
}

/** Parse a raw error string into a clean headline, readable summary, and optional technical details. */
export function parseChatError(
  raw: string,
  options?: { defaultHeadline?: string; isModelFailure?: boolean },
): FormattedChatError {
  const modelMsg = detectModelFailureMessage(raw);
  const detail = (modelMsg ?? raw).trim();
  const isModelFailure = options?.isModelFailure ?? modelMsg !== null;
  const defaultHeadline = options?.defaultHeadline ?? (isModelFailure ? "Run stopped on an error" : "Request failed");

  if (!detail) {
    return {
      headline: defaultHeadline,
      summary: "The operation could not be completed. Retry or check your connection.",
      detail: "",
      hasTechnical: false,
      isModelFailure,
    };
  }

  if (isModelFailure) {
    for (const pat of KNOWN_PATTERNS) {
      if (pat.test.test(detail)) {
        return {
          headline: pat.headline,
          summary: pat.summary,
          detail,
          hasTechnical: looksTechnical(detail, pat.summary),
          isModelFailure,
        };
      }
    }
  }

  const cleaned = cleanRawErrorText(detail);
  const isBadReq = isModelFailure && /\b(?:400|badrequesterror|invalidrequesterror|unprocessable)\b/i.test(detail);
  const headline = isBadReq ? "Model request rejected" : defaultHeadline;
  const summary = cleaned || (isModelFailure
    ? "The provider rejected the request. Expand technical details or retry."
    : "The operation could not be completed. Expand technical details or retry.");

  return {
    headline,
    summary,
    detail,
    hasTechnical: looksTechnical(detail, summary),
    isModelFailure,
  };
}
