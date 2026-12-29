// A human message from an API error. The backend returns Problem { code, message } (422 validation
// errors are a FastAPI detail array), so unwrap whichever shape arrived.

export function problemText(error: unknown, fallback = "something went wrong"): string {
  if (!error) return fallback;
  if (typeof error === "string") return error;
  if (typeof error === "object") {
    const e = error as { message?: unknown; detail?: unknown };
    if (typeof e.message === "string") return e.message;
    if (typeof e.detail === "string") return e.detail;
    if (Array.isArray(e.detail)) {
      const msgs = e.detail.map((d) => (d && typeof d === "object" && "msg" in d ? String((d as { msg: unknown }).msg) : String(d)));
      if (msgs.length) return msgs.join("; ");
    }
  }
  return fallback;
}
