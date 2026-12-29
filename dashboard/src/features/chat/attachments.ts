// Validated multimodal image attachment helpers for Chat Composer & NewChat.
// Only PNG, JPEG, and WEBP are accepted (max 4 images per message, 5 MB per file).

import { api } from "../../shared/api/client";
import type { components } from "../../shared/api/schema";

export type AttachmentIn = components["schemas"]["AttachmentIn"];
export type AttachmentOut = components["schemas"]["AttachmentOut"];

export const MAX_ATTACHMENTS = 4;
export const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;
export const ALLOWED_IMAGE_MIMES = ["image/png", "image/jpeg", "image/webp"] as const;
const ALLOWED_MIME_SET = new Set<string>(ALLOWED_IMAGE_MIMES);
const ALLOWED_EXT_RE = /\.(png|jpe?g|webp)$/i;
const REJECTED_EXT_RE = /\.(svgz?|html?|xhtml|xml|gif|bmp|pdf|js|mjs)$/i;

export function isAllowedImageFile(file: File): boolean {
  const name = file.name || "";
  if (REJECTED_EXT_RE.test(name)) return false;
  if (file.type) {
    return ALLOWED_MIME_SET.has(file.type.toLowerCase());
  }
  return ALLOWED_EXT_RE.test(name);
}

export function validateImageFiles(
  files: File[],
  existingCount: number,
): { accepted: File[]; error: string } {
  const accepted: File[] = [];
  const errors: string[] = [];
  let remaining = Math.max(0, MAX_ATTACHMENTS - existingCount);

  for (const file of files) {
    if (!isAllowedImageFile(file)) {
      errors.push(`${file.name || "File"}: only PNG, JPEG, and WEBP images are supported.`);
      continue;
    }
    if (file.size > MAX_ATTACHMENT_BYTES) {
      errors.push(`${file.name || "Image"}: exceeds the 5 MB limit.`);
      continue;
    }
    if (remaining <= 0) {
      errors.push(`Maximum ${MAX_ATTACHMENTS} images per message.`);
      continue;
    }
    accepted.push(file);
    remaining -= 1;
  }

  return { accepted, error: errors[0] ?? "" };
}

function parseProblemDetail(raw: string, fallback: string): string {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object") {
      const rec = parsed as Record<string, unknown>;
      if (typeof rec.message === "string" && rec.message) return rec.message;
      if (typeof rec.detail === "string" && rec.detail) return rec.detail;
      if (typeof rec.title === "string" && rec.title) return rec.title;
    }
  } catch {
    // Non-JSON response body
  }
  return fallback;
}

function isAttachmentOut(value: unknown): value is AttachmentOut {
  if (!value || typeof value !== "object") return false;
  const rec = value as Record<string, unknown>;
  return typeof rec.sha256 === "string"
    && (rec.mime === "image/png" || rec.mime === "image/jpeg" || rec.mime === "image/webp")
    && typeof rec.size === "number"
    && typeof rec.width === "number"
    && typeof rec.height === "number"
    && typeof rec.name === "string";
}

function sendAttachmentXhrOnce(
  sessionId: string,
  file: File,
  onProgress: (pct: number) => void,
): Promise<{ status: number; responseText: string }> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const form = new FormData();
    form.append("file", file);

    xhr.open("POST", `/api/agent/sessions/${encodeURIComponent(sessionId)}/attachments`);
    const token = api.token();
    if (token) {
      xhr.setRequestHeader("Authorization", `Bearer ${token}`);
    }
    xhr.upload.onprogress = (e: ProgressEvent) => {
      if (e.lengthComputable && e.total > 0) {
        onProgress(Math.min(100, Math.round((e.loaded / e.total) * 100)));
      }
    };
    xhr.onload = () => resolve({ status: xhr.status, responseText: xhr.responseText });
    xhr.onerror = () => reject(new Error("Network error while uploading image."));
    xhr.send(form);
  });
}

/** Upload one validated image via XMLHttpRequest so progress events stream cleanly with Bearer auth & 401 retry. */
export async function uploadAttachmentXhr(
  sessionId: string,
  file: File,
  onProgress: (pct: number) => void,
): Promise<AttachmentOut> {
  let res = await sendAttachmentXhrOnce(sessionId, file, onProgress);
  if (res.status === 401 && await api.refresh()) {
    onProgress(0);
    res = await sendAttachmentXhrOnce(sessionId, file, onProgress);
  }
  if (res.status >= 200 && res.status < 300) {
    try {
      const parsed: unknown = JSON.parse(res.responseText);
      if (isAttachmentOut(parsed)) {
        onProgress(100);
        return parsed;
      }
    } catch {
      // Fall through to error throw
    }
    throw new Error("Invalid upload response from server.");
  }
  throw new Error(parseProblemDetail(res.responseText, `Upload failed (${res.status}).`));
}
