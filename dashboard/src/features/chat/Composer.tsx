// Chat message composer with cursor-aware /slug skill autocomplete, @tool/@target mention
// autocomplete (.pop / .mi), approved-model picker, multimodal image upload (XHR progress,
// paste, drag-and-drop, alt text, vision check), .m3 mode pips, and Firefox auto-grow fallback.

import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ClipboardEvent,
  type DragEvent,
  type KeyboardEvent,
} from "react";

import { Link } from "react-router-dom";

import { cachedFetch } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import type { components } from "../../shared/api/schema";
import { Button } from "../../shared/ui/Button";
import { Icon, PATHS } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";
import {
  MAX_ATTACHMENTS,
  uploadAttachmentXhr,
  validateImageFiles,
  type AttachmentIn,
} from "./attachments";
import { type Store, useSlice } from "./session-store";
import { MODE_LABEL, MODE_PIPS } from "./status";

type SkillSummary = components["schemas"]["SkillSummary"];
type AvailableModel = components["schemas"]["AvailableModel"];
type AgentToolInfo = components["schemas"]["AgentToolInfo"];

type Trigger =
  | { kind: "skill"; query: string; start: number; end: number; prepend?: boolean }
  | { kind: "mention"; query: string; start: number; end: number };

type MentionOption =
  | { kind: "tool"; key: string; insert: string; primary: string; meta: string; badge: string; desc: string }
  | { kind: "target"; key: string; insert: string; primary: string; meta: string; badge: string; desc: string };

export interface PendingImageFile {
  file: File;
  alt: string;
}

interface AttachmentDraft {
  id: string;
  file: File;
  name: string;
  previewUrl: string;
  alt: string;
  progress: number;
  status: "pending" | "uploading" | "ready" | "error";
  error: string;
  uploaded?: AttachmentIn;
}

const SCOPE_RANK: Record<string, number> = { builtin: 0, shared: 1, personal: 2 };
const SLASH_BEFORE_CARET = /^\/([a-zA-Z0-9_-]*)$/;
const AT_BEFORE_CARET = /(?:^|\s)@([a-zA-Z0-9_.:/-]*)$/;
const LEADING_SLASH_CMD = /^\/[a-zA-Z0-9][a-zA-Z0-9-]{0,47}\s*/;
const SHOW_CHAR_COUNT_AT = 2000;
const WARN_CHAR_COUNT_AT = 12000;

function dedupeSkills(items: SkillSummary[]): SkillSummary[] {
  const best = new Map<string, SkillSummary>();
  for (const s of items) {
    const cur = best.get(s.slug);
    if (!cur || (SCOPE_RANK[s.scope] ?? 0) >= (SCOPE_RANK[cur.scope] ?? 0)) best.set(s.slug, s);
  }
  return [...best.values()].sort((a, b) => a.slug.localeCompare(b.slug));
}

function detectTrigger(draft: string, caret: number): Trigger | null {
  const pos = Math.max(0, Math.min(caret, draft.length));
  const before = draft.slice(0, pos);
  const slash = SLASH_BEFORE_CARET.exec(before);
  if (slash) {
    return { kind: "skill", query: (slash[1] ?? "").toLowerCase(), start: 0, end: pos };
  }
  const at = AT_BEFORE_CARET.exec(before);
  if (at) {
    const q = at[1] ?? "";
    const start = pos - q.length - 1;
    return { kind: "mention", query: q.toLowerCase(), start, end: pos };
  }
  return null;
}

function shortModelName(id: string): string {
  if (!id) return "Default model";
  const parts = id.split("/");
  return parts[parts.length - 1] || id;
}

function modelProvider(id: string): string {
  const idx = id.indexOf("/");
  return idx > 0 ? id.slice(0, idx) : "";
}

function supportsFieldSizing(): boolean {
  return typeof CSS !== "undefined" && typeof CSS.supports === "function" && CSS.supports("field-sizing", "content");
}

function buildTargetMentions(hosts: Record<string, string>, inScope: string[]): MentionOption[] {
  const seen = new Set<string>();
  const out: MentionOption[] = [];
  for (const [name, ip] of Object.entries(hosts)) {
    const key = ip || name;
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push({
      kind: "target",
      key: `target:${name}:${ip}`,
      insert: ip || name,
      primary: `@${name}`,
      meta: ip && ip !== name ? ip : "Lab host",
      badge: "target",
      desc: ip && ip !== name ? `In-scope lab host (${ip})` : "In-scope lab host",
    });
  }
  for (const entry of inScope) {
    if (!entry || seen.has(entry)) continue;
    seen.add(entry);
    out.push({
      kind: "target",
      key: `scope:${entry}`,
      insert: entry,
      primary: `@${entry}`,
      meta: "In-scope target",
      badge: "scope",
      desc: "Authorized lab scope entry",
    });
  }
  return out;
}

export function Composer({
  store,
  canChat,
  canConfigureModels = false,
  menuPlacement = "up",
  busy = false,
  showMode = true,
  labId = null,
  sessionId = null,
  modelId,
  prefill = null,
  onModelChange,
  onSend,
  onStop,
  onResume,
}: {
  store: Store;
  canChat: boolean;
  canConfigureModels?: boolean;
  menuPlacement?: "up" | "down";
  busy?: boolean;
  showMode?: boolean;
  labId?: string | null;
  sessionId?: string | null;
  modelId?: string;
  prefill?: { text: string; seq: number } | null;
  onModelChange?: (id: string) => void;
  onSend: (
    text: string,
    attachments?: AttachmentIn[],
    pendingFiles?: PendingImageFile[],
  ) => void | boolean | Promise<void | boolean>;
  onStop: () => void;
  onResume: () => void;
}) {
  const status = useSlice(store, (s) => s.status);
  const mode = useSlice(store, (s) => s.mode);
  const storeModelId = useSlice(store, (s) => s.modelId);
  const activeModel = modelId !== undefined ? modelId : storeModelId;

  const [draft, setDraft] = useState("");
  const [caret, setCaret] = useState(0);
  const [skills, setSkills] = useState<SkillSummary[]>([]);
  const [tools, setTools] = useState<AgentToolInfo[]>([]);
  const [targets, setTargets] = useState<MentionOption[]>([]);
  const [models, setModels] = useState<AvailableModel[]>([]);
  const [modelOpen, setModelOpen] = useState(false);
  const [manualSkillOpen, setManualSkillOpen] = useState(false);
  const [pickedIdx, setPickedIdx] = useState(0);
  const [dismissed, setDismissed] = useState<string | null>(null);
  const [lastPrefillSeq, setLastPrefillSeq] = useState(-1);
  const [caretReq, setCaretReq] = useState<{ pos: number; seq: number } | null>(null);
  const [attachments, setAttachments] = useState<AttachmentDraft[]>([]);
  const [attachError, setAttachError] = useState("");
  const [dragOver, setDragOver] = useState(false);

  const ta = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const urlsRef = useRef<Set<string>>(new Set());
  const attachSeqRef = useRef(0);
  const dragDepthRef = useRef(0);

  if (canChat && prefill && prefill.seq !== lastPrefillSeq) {
    setLastPrefillSeq(prefill.seq);
    setDraft(prefill.text);
    setCaret(prefill.text.length);
    setManualSkillOpen(false);
    setDismissed(null);
  }

  useEffect(() => {
    const liveUrls = urlsRef.current;
    return () => {
      for (const u of liveUrls) URL.revokeObjectURL(u);
      liveUrls.clear();
    };
  }, []);

  useEffect(() => {
    if (canChat && prefill && ta.current) {
      ta.current.focus();
      ta.current.setSelectionRange(prefill.text.length, prefill.text.length);
    }
  }, [canChat, prefill]);

  useEffect(() => {
    if (!canChat) return;
    let alive = true;
    void Promise.all([
      cachedFetch("skills:list", () => client.GET("/api/skills").then((r) => r.data)).catch(() => undefined),
      cachedFetch("agent:tools", () => client.GET("/api/agent/tools").then((r) => r.data)).catch(() => undefined),
    ]).then(([skillsData, toolsData]) => {
      if (!alive) return;
      if (skillsData) setSkills(dedupeSkills(skillsData));
      if (toolsData) setTools(toolsData);
    });
    return () => { alive = false; };
  }, [canChat]);

  useEffect(() => {
    if (!canChat || !labId) return;
    let alive = true;
    void Promise.all([
      cachedFetch(`llm:avail:${labId}`, () => client.GET("/api/llm/available", { params: { query: { lab_id: labId } } }).then((r) => r.data)).catch(() => undefined),
      cachedFetch(`lab:${labId}`, () => client.GET("/api/labs/{lab_id}", { params: { path: { lab_id: labId } } }).then((r) => r.data)).catch(() => undefined),
    ]).then(([modelsData, labData]) => {
      if (!alive) return;
      if (modelsData) setModels(modelsData);
      if (labData) setTargets(buildTargetMentions(labData.hosts ?? {}, labData.scope?.in_scope ?? []));
    });
    return () => { alive = false; };
  }, [canChat, labId]);

  useEffect(() => {
    const el = ta.current;
    if (!el || supportsFieldSizing()) return;
    el.style.height = "auto";
    if (el.scrollHeight > 0) {
      el.style.height = `${Math.min(el.scrollHeight, 180)}px`;
    }
  }, [draft]);

  useEffect(() => {
    const el = ta.current;
    if (!el || !caretReq) return;
    el.focus();
    el.setSelectionRange(caretReq.pos, caretReq.pos);
  }, [caretReq]);

  const activeModelSpec = useMemo(
    () => models.find((m) => m.id === activeModel),
    [models, activeModel],
  );
  const visionBlocked = activeModelSpec?.supports_vision === false;
  const visionAlternative = useMemo(
    () => models.find((m) => m.id !== activeModel && m.supports_vision === true) ?? null,
    [models, activeModel],
  );

  const revokeUrl = useCallback((url: string): void => {
    if (urlsRef.current.has(url)) {
      URL.revokeObjectURL(url);
      urlsRef.current.delete(url);
    }
  }, []);

  const addFiles = useCallback((incoming: File[]): void => {
    if (incoming.length === 0) return;
    if (visionBlocked) {
      setAttachError("Selected model does not support images. Switch to a vision-capable model to attach files.");
      return;
    }
    const { accepted, error } = validateImageFiles(incoming, attachments.length);
    setAttachError(error);
    if (accepted.length === 0) return;

    const newDrafts: AttachmentDraft[] = accepted.map((file) => {
      const url = URL.createObjectURL(file);
      urlsRef.current.add(url);
      return {
        id: `att-${++attachSeqRef.current}`,
        file,
        name: file.name || "image.png",
        previewUrl: url,
        alt: "",
        progress: sessionId ? 0 : 100,
        status: sessionId ? "uploading" : "pending",
        error: "",
      };
    });

    setAttachments((cur) => [...cur, ...newDrafts]);

    if (!sessionId) return;
    for (const item of newDrafts) {
      void uploadAttachmentXhr(sessionId, item.file, (pct) => {
        setAttachments((cur) => cur.map((a) => (a.id === item.id ? { ...a, progress: pct } : a)));
      }).then((out) => {
        setAttachments((cur) => cur.map((a) => (
          a.id === item.id
            ? { ...a, status: "ready", progress: 100, uploaded: { ...out, alt: a.alt } }
            : a
        )));
      }).catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : "Upload failed.";
        setAttachments((cur) => cur.map((a) => (a.id === item.id ? { ...a, status: "error", error: msg } : a)));
        setAttachError(msg);
      });
    }
  }, [attachments.length, sessionId, visionBlocked]);

  const removeAttachment = useCallback((id: string): void => {
    setAttachments((cur) => {
      const target = cur.find((a) => a.id === id);
      if (target) revokeUrl(target.previewUrl);
      return cur.filter((a) => a.id !== id);
    });
  }, [revokeUrl]);

  const updateAlt = useCallback((id: string, alt: string): void => {
    setAttachments((cur) => cur.map((a) => (
      a.id === id
        ? { ...a, alt, uploaded: a.uploaded ? { ...a.uploaded, alt } : undefined }
        : a
    )));
  }, []);

  const mentionPool = useMemo<MentionOption[]>(() => [
    ...tools.map((t): MentionOption => ({
      kind: "tool",
      key: `tool:${t.name}`,
      insert: t.name,
      primary: `@${t.name}`,
      meta: t.category,
      badge: t.klass,
      desc: t.description,
    })),
    ...targets,
  ], [tools, targets]);

  if (!canChat) return null;

  const detected = detectTrigger(draft, caret);
  const trigger: Trigger | null = detected ?? (manualSkillOpen ? { kind: "skill", query: "", start: 0, end: 0, prepend: true } : null);
  const dismissKey = `${draft}@${caret}`;

  const skillMatches = trigger?.kind === "skill"
    ? skills.filter((s) => {
      const q = trigger.query;
      if (!q) return true;
      return s.slug.toLowerCase().includes(q)
        || s.title.toLowerCase().includes(q)
        || s.description.toLowerCase().includes(q)
        || s.services.some((sv) => sv.toLowerCase().includes(q));
    }).slice(0, 8)
    : [];

  const mentionMatches = trigger?.kind === "mention"
    ? mentionPool.filter((m) => {
      const q = trigger.query;
      if (!q) return true;
      return m.insert.toLowerCase().includes(q)
        || m.primary.toLowerCase().includes(q)
        || m.meta.toLowerCase().includes(q)
        || m.desc.toLowerCase().includes(q);
    }).slice(0, 10)
    : [];

  const activeListLen = trigger?.kind === "skill" ? skillMatches.length : trigger?.kind === "mention" ? mentionMatches.length : 0;
  const showSkillPicker = trigger?.kind === "skill" && dismissed !== dismissKey && (skillMatches.length > 0 || trigger.query.length > 0 || manualSkillOpen);
  const showMentionPicker = trigger?.kind === "mention" && dismissed !== dismissKey && (mentionMatches.length > 0 || trigger.query.length > 0 || mentionPool.length > 0);
  const showPicker = showSkillPicker || showMentionPicker;
  const activeIdx = activeListLen > 0 ? Math.min(pickedIdx, activeListLen - 1) : 0;

  const chooseSkill = (slug: string): void => {
    let next: string;
    let nextPos: number;
    if (trigger?.kind === "skill" && !trigger.prepend) {
      const tail = draft.slice(trigger.end).replace(/^\s+/, "");
      next = `/${slug} ${tail}`;
      nextPos = slug.length + 2;
    } else {
      const stripped = draft.replace(LEADING_SLASH_CMD, "");
      next = `/${slug} ${stripped}`;
      nextPos = slug.length + 2;
    }
    setCaret(nextPos);
    setCaretReq((prev) => ({ pos: nextPos, seq: (prev?.seq ?? 0) + 1 }));
    setDraft(next);
    setManualSkillOpen(false);
    setPickedIdx(0);
    setDismissed(null);
  };

  const chooseMention = (insert: string): void => {
    if (!trigger || trigger.kind !== "mention") return;
    const prefix = draft.slice(0, trigger.start);
    const suffix = draft.slice(trigger.end).replace(/^\s+/, "");
    const token = `@${insert} `;
    const next = `${prefix}${token}${suffix}`;
    const nextPos = prefix.length + token.length;
    setCaret(nextPos);
    setCaretReq((prev) => ({ pos: nextPos, seq: (prev?.seq ?? 0) + 1 }));
    setDraft(next);
    setPickedIdx(0);
    setDismissed(null);
  };

  const openSkillButton = (): void => {
    setModelOpen(false);
    setDismissed(null);
    setPickedIdx(0);
    setManualSkillOpen((v) => !v);
    ta.current?.focus();
  };

  const openMentionButton = (): void => {
    setModelOpen(false);
    setManualSkillOpen(false);
    setDismissed(null);
    setPickedIdx(0);
    const pos = Math.max(0, Math.min(ta.current?.selectionStart ?? draft.length, draft.length));
    const before = draft.slice(0, pos);
    const after = draft.slice(pos);
    const pad = before.length > 0 && !/\s$/.test(before) ? " " : "";
    const next = `${before}${pad}@${after}`;
    const nextPos = before.length + pad.length + 1;
    setCaret(nextPos);
    setCaretReq((prev) => ({ pos: nextPos, seq: (prev?.seq ?? 0) + 1 }));
    setDraft(next);
  };

  const triggerFilePicker = (): void => {
    if (visionBlocked) {
      setAttachError("Selected model does not support images. Switch to a vision-capable model to attach files.");
      return;
    }
    fileInputRef.current?.click();
  };

  const onPaste = (e: ClipboardEvent<HTMLTextAreaElement>): void => {
    const items = e.clipboardData?.items;
    if (!items) return;
    const files: File[] = [];
    for (let i = 0; i < items.length; i += 1) {
      const it = items[i];
      if (it && it.kind === "file") {
        const f = it.getAsFile();
        if (f) files.push(f);
      }
    }
    if (files.length > 0) {
      e.preventDefault();
      addFiles(files);
    }
  };

  const onDragEnter = (e: DragEvent<HTMLDivElement>): void => {
    e.preventDefault();
    dragDepthRef.current += 1;
    setDragOver(true);
  };

  const onDragOver = (e: DragEvent<HTMLDivElement>): void => {
    e.preventDefault();
  };

  const onDragLeave = (e: DragEvent<HTMLDivElement>): void => {
    e.preventDefault();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) setDragOver(false);
  };

  const onDrop = (e: DragEvent<HTMLDivElement>): void => {
    e.preventDefault();
    dragDepthRef.current = 0;
    setDragOver(false);
    const files = e.dataTransfer?.files ? Array.from(e.dataTransfer.files) : [];
    addFiles(files);
  };

  const uploadingAny = attachments.some((a) => a.status === "uploading");
  const running = status === "running";
  const paused = status === "paused";
  const submitting = running || busy || uploadingAny;

  const send = (): void => {
    const text = draft.trim();
    if (!text || submitting) return;
    const readyRefs: AttachmentIn[] = attachments
      .filter((a): a is AttachmentDraft & { uploaded: AttachmentIn } => a.status === "ready" && !!a.uploaded)
      .map((a) => ({ ...a.uploaded, alt: a.alt.trim() }));
    const pendingFiles: PendingImageFile[] = attachments
      .filter((a) => a.status === "pending")
      .map((a) => ({ file: a.file, alt: a.alt.trim() }));

    const prevDraft = draft;
    const prevCaret = caret;
    const sentUrls = attachments.filter((a) => a.status === "ready" || a.status === "pending");

    setDraft("");
    setCaret(0);
    setManualSkillOpen(false);
    setDismissed(null);
    setAttachError("");
    if (ta.current) ta.current.style.height = "auto";

    const clearSent = (): void => {
      for (const a of sentUrls) revokeUrl(a.previewUrl);
      setAttachments((cur) => cur.filter((a) => a.status === "error"));
    };
    const restore = (): void => {
      setDraft((cur) => (cur ? cur : prevDraft));
      setCaret((cur) => (cur ? cur : prevCaret));
    };

    try {
      const res = pendingFiles.length > 0
        ? onSend(text, readyRefs, pendingFiles)
        : readyRefs.length > 0
          ? onSend(text, readyRefs)
          : onSend(text);
      if (res === false) {
        restore();
      } else if (res && typeof (res as Promise<void | boolean>).then === "function") {
        void (res as Promise<void | boolean>)
          .then((ok) => {
            if (ok === false) restore();
            else clearSent();
          })
          .catch(restore);
      } else {
        clearSent();
      }
    } catch {
      restore();
    }
  };

  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>): void => {
    if (e.nativeEvent.isComposing) return;
    if (showPicker) {
      if (e.key === "Escape") { e.preventDefault(); setDismissed(dismissKey); setManualSkillOpen(false); return; }
      if (activeListLen > 0) {
        if (e.key === "ArrowDown") { e.preventDefault(); setPickedIdx((activeIdx + 1) % activeListLen); return; }
        if (e.key === "ArrowUp") { e.preventDefault(); setPickedIdx((activeIdx - 1 + activeListLen) % activeListLen); return; }
        if (e.key === "Enter" || e.key === "Tab") {
          if (showSkillPicker) {
            const picked = skillMatches[activeIdx];
            if (picked) { e.preventDefault(); chooseSkill(picked.slug); return; }
          } else if (showMentionPicker) {
            const picked = mentionMatches[activeIdx];
            if (picked) { e.preventDefault(); chooseMention(picked.insert); return; }
          }
        }
      }
    }
    if (e.key === "Escape") {
      if (modelOpen) { e.preventDefault(); setModelOpen(false); return; }
      if (running) { e.preventDefault(); onStop(); return; }
    }
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); }
  };

  const pips = MODE_PIPS[mode] ?? 1;
  const canSubmit = draft.trim().length > 0 && !submitting;
  const showModelPicker = !!onModelChange && (models.length > 0 || !!activeModel);
  const activeListboxId = showSkillPicker ? "comp-skill-list" : showMentionPicker ? "comp-mention-list" : undefined;
  const activeOptionId = activeListLen > 0
    ? showSkillPicker
      ? `comp-skill-opt-${activeIdx}`
      : showMentionPicker
        ? `comp-mention-opt-${activeIdx}`
        : undefined
    : undefined;
  const showCharCount = draft.length >= SHOW_CHAR_COUNT_AT;
  const charCountWarn = draft.length >= WARN_CHAR_COUNT_AT;
  const showStatusLine = running || uploadingAny || attachments.length > 0 || showCharCount;

  return (
    <div
      className={`comp-dropzone${dragOver ? " over" : ""}`}
      onDragEnter={onDragEnter}
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
    >
      <div className="comp" style={{ position: "relative" }} aria-busy={busy || uploadingAny || undefined}>
        {dragOver && (
          <div className="comp-drop-hint s12 sb" aria-hidden="true">
            Drop PNG, JPEG, or WEBP to attach
          </div>
        )}
        {(modelOpen || manualSkillOpen) && (
          <button type="button" className="ov" aria-label="Close picker"
            onClick={() => { setModelOpen(false); setManualSkillOpen(false); }} />
        )}
        {showSkillPicker && (
          <div id="comp-skill-list" role="listbox" aria-label="Skills" className={`pop scroll comp-pop ${menuPlacement}`}>
            <div className="lab" style={{ padding: "6px 10px 4px" }}>Skills (/)</div>
            {skillMatches.length === 0 ? (
              <div className="s13 t3" style={{ padding: "8px 10px" }}>No matching skills</div>
            ) : skillMatches.map((s, idx) => (
              <button id={`comp-skill-opt-${idx}`} key={`${s.scope}:${s.slug}`} type="button" role="option" aria-selected={idx === activeIdx}
                onMouseDown={(e) => { e.preventDefault(); chooseSkill(s.slug); }}
                className="mi col" style={{ alignItems: "stretch", gap: 2, background: idx === activeIdx ? "var(--sub)" : undefined }}>
                <span className="row" style={{ gap: 8, width: "100%" }}>
                  <span className="mono s12 b">/{s.slug}</span>
                  <span className="s13 el sp">{s.title}</span>
                  <span className="s12 t3 mono">{s.scope}</span>
                </span>
                {s.description && <span className="s12 t3 el">{s.description}</span>}
              </button>
            ))}
          </div>
        )}
        {showMentionPicker && (
          <div id="comp-mention-list" role="listbox" aria-label="Tools and targets" className={`pop scroll comp-pop mention ${menuPlacement}`}>
            <div className="lab" style={{ padding: "6px 10px 4px" }}>Tools &amp; Lab Targets (@)</div>
            {mentionMatches.length === 0 ? (
              <div className="s13 t3" style={{ padding: "8px 10px" }}>No matching tools or targets</div>
            ) : mentionMatches.map((m, idx) => (
              <button id={`comp-mention-opt-${idx}`} key={m.key} type="button" role="option" aria-selected={idx === activeIdx}
                onMouseDown={(e) => { e.preventDefault(); chooseMention(m.insert); }}
                className="mi col" style={{ alignItems: "stretch", gap: 2, background: idx === activeIdx ? "var(--sub)" : undefined }}>
                <span className="row" style={{ gap: 8, width: "100%" }}>
                  <span className="mono s12 b">{m.primary}</span>
                  <span className="s12 t3 el sp">{m.meta}</span>
                  <span className="s12 t3 mono">{m.badge}</span>
                </span>
                {m.desc && <span className="s12 t3 el">{m.desc}</span>}
              </button>
            ))}
          </div>
        )}
        {modelOpen && showModelPicker && (
          <div role="listbox" aria-label="Models" className={`pop scroll comp-model-pop ${menuPlacement}`}>
            <div className="lab" style={{ padding: "6px 10px 4px" }}>Approved models</div>
            <button type="button" role="option" aria-selected={!activeModel} className="mi"
              onClick={() => { onModelChange(""); setModelOpen(false); }}>
              <span className="sp col" style={{ minWidth: 0 }}>
                <span className="b el">Default model</span>
                <span className="s12 t3 el">Lab admin default</span>
              </span>
              {!activeModel && <Icon path={ICONS_EXTRA.check} size={15} />}
            </button>
            {models.map((m) => {
              const on = activeModel === m.id;
              const prov = modelProvider(m.id);
              const meta = [prov, m.context ? `${Math.round(m.context / 1000)}k ctx` : ""].filter(Boolean).join(" · ");
              return (
                <button key={m.id} type="button" role="option" aria-selected={on} className="mi"
                  onClick={() => { onModelChange(m.id); setModelOpen(false); }}>
                  <span className="sp col" style={{ minWidth: 0 }}>
                    <span className="b el mono s12">{shortModelName(m.id)}</span>
                    {meta && <span className="s12 t3 el">{meta}</span>}
                  </span>
                  {on && <Icon path={ICONS_EXTRA.check} size={15} />}
                </button>
              );
            })}
          </div>
        )}

        {visionBlocked && (
          <div className="comp-vision-warn row s12" role="status">
            <span className="sp">Selected model does not support images.</span>
            {visionAlternative && onModelChange ? (
              <button
                type="button"
                className="btn g s12"
                onClick={() => { setAttachError(""); onModelChange(visionAlternative.id); }}
              >
                Switch to vision model
              </button>
            ) : canConfigureModels ? (
              <Link to="/models" className="md-link s12">Configure vision model</Link>
            ) : (
              <span className="s12 t3">Ask an admin to configure a vision model.</span>
            )}
          </div>
        )}

        {attachError && (
          <p className="s12 comp-attach-err" role="alert">{attachError}</p>
        )}

        {attachments.length > 0 && (
          <div className="comp-attach-strip" aria-label="Attached images">
            {attachments.map((item) => (
              <div key={item.id} className="comp-attach">
                <img src={item.previewUrl} alt={item.alt || item.name} className="comp-attach-thumb" />
                <div className="comp-attach-meta col">
                  <span className="s12 mono el">{item.name}</span>
                  {item.status === "uploading" && (
                    <div
                      className="ctx-bar comp-progress"
                      role="progressbar"
                      aria-label={`Uploading ${item.name}`}
                      aria-valuenow={item.progress}
                      aria-valuemin={0}
                      aria-valuemax={100}
                    >
                      <span className="ctx-fill" style={{ width: `${Math.max(4, item.progress)}%` }} />
                    </div>
                  )}
                  {item.status === "error" ? (
                    <span className="s12 comp-attach-err el">{item.error}</span>
                  ) : (
                    <input
                      type="text"
                      className="comp-attach-alt s12"
                      aria-label={`Alt text for ${item.name}`}
                      placeholder="Alt text (optional)"
                      value={item.alt}
                      maxLength={160}
                      onChange={(e) => updateAlt(item.id, e.target.value)}
                    />
                  )}
                </div>
                <button
                  type="button"
                  className="comp-attach-rm"
                  aria-label={`Remove ${item.name}`}
                  onClick={() => removeAttachment(item.id)}
                >
                  <Icon path={ICONS_EXTRA.x} size={13} />
                </button>
              </div>
            ))}
          </div>
        )}

        <input
          ref={fileInputRef}
          type="file"
          accept="image/png,image/jpeg,image/webp"
          multiple
          className="sr-only"
          aria-label="Attach image files"
          onChange={(e) => {
            const picked = e.target.files ? Array.from(e.target.files) : [];
            e.target.value = "";
            addFiles(picked);
          }}
        />

        <textarea
          ref={ta}
          rows={1}
          disabled={busy}
          aria-label="Message the agent"
          aria-controls={activeListboxId}
          aria-activedescendant={activeOptionId}
          placeholder={busy ? "Starting session…" : "Message the agent… (/ skills, @ tools & targets)"}
          value={draft}
          onChange={(e) => {
            const val = e.target.value;
            setDraft(val);
            setCaret(e.target.selectionStart ?? val.length);
            setManualSkillOpen(false);
            setPickedIdx(0);
            setDismissed(null);
          }}
          onPaste={onPaste}
          onClick={(e) => setCaret(e.currentTarget.selectionStart ?? draft.length)}
          onKeyUp={(e) => setCaret(e.currentTarget.selectionStart ?? draft.length)}
          onKeyDown={onKey}
        />
        <div className="row" style={{ gap: 2, marginLeft: -8 }}>
          {showMode && (
            <span className="cb" title="Mode is set by the plan" aria-label={`Mode: ${MODE_LABEL[mode] ?? mode}`}>
              <span className="m3" aria-hidden="true">
                <i className={pips >= 1 ? "f" : undefined} />
                <i className={pips >= 2 ? "f" : undefined} />
                <i className={pips >= 3 ? "f" : undefined} />
              </span>
              {MODE_LABEL[mode] ?? mode}
            </span>
          )}
          <button
            type="button"
            className="cb"
            disabled={busy}
            aria-label="Attach image"
            aria-disabled={visionBlocked || attachments.length >= MAX_ATTACHMENTS ? "true" : undefined}
            title={visionBlocked ? "Active model does not support images" : "Attach PNG, JPEG, or WEBP (max 4, 5 MB each)"}
            onClick={triggerFilePicker}
          >
            <Icon path={PATHS.plus} size={15} />
          </button>
          <button type="button" className={`cb mono${showSkillPicker ? " on" : ""}`} disabled={busy}
            aria-label="Insert skill" title="Skills (/)" onClick={openSkillButton}>/</button>
          <button type="button" className={`cb mono${showMentionPicker ? " on" : ""}`} disabled={busy}
            aria-label="Mention tool or target" title="Tools & lab targets (@)" onClick={openMentionButton}>@</button>
          <span className="sp" />
          {showModelPicker && (
            <button type="button" className={`cb${modelOpen ? " on" : ""}`} disabled={busy}
              aria-haspopup="listbox" aria-expanded={modelOpen} aria-label="Choose model"
              title={activeModel || "Default model"} onClick={() => { setManualSkillOpen(false); setModelOpen((o) => !o); }}>
              <span className="el" style={{ maxWidth: 160 }}>{shortModelName(activeModel)}</span>
              <Icon path={PATHS.down} size={14} />
            </button>
          )}
          {paused && <Button onClick={onResume}>Resume</Button>}
          {running
            ? <button type="button" className="snd" aria-label="Stop" title="Stop generating (Esc)" onClick={onStop}><Icon path={ICONS_EXTRA.stop} size={12} /></button>
            : <button type="button" className={`snd${canSubmit ? "" : " off"}`} aria-label="Send" title="Send (Enter)" onClick={send} disabled={!canSubmit}><Icon path={ICONS_EXTRA.up} /></button>}
        </div>
        {showStatusLine && (
          <div className="row comp-meta s12 t3" aria-live="polite">
            {running && <span>Agent running · Esc to stop</span>}
            {!running && uploadingAny && <span>Uploading image…</span>}
            {!running && !uploadingAny && attachments.length > 0 && (
              <span className={attachments.length >= MAX_ATTACHMENTS ? "comp-count warn num" : "num"}>
                {attachments.length}/{MAX_ATTACHMENTS} images
              </span>
            )}
            <span className="sp" />
            {running && attachments.length > 0 && (
              <span className={attachments.length >= MAX_ATTACHMENTS ? "comp-count warn num" : "num"}>
                {attachments.length}/{MAX_ATTACHMENTS} images
              </span>
            )}
            {showCharCount && (
              <span className={`mono num${charCountWarn ? " comp-count warn" : ""}`}>
                {draft.length.toLocaleString()} chars
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
