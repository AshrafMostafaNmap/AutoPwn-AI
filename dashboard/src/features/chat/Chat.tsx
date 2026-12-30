// The chat workspace (F7): a resuming live transcript with streamed tokens, inline tool-run steps,
// multimodal attachments, Q4 historical read-only mode, ConfirmDialog archive/delete, the plan card,
// and the question card. Live state lives outside React (session-store.ts) so deltas stay scoped.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";

import { useAuth } from "../../app/AuthProvider";
import { useLabEvents } from "../../app/LabEventsProvider";
import { useLabs } from "../../app/LabProvider";
import { canChat as roleCanChat, effectiveRole } from "../../app/nav";
import { useMyPermissions } from "../../app/permissions";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import { IconButton } from "../../shared/ui/Button";
import { ConfirmDialog } from "../../shared/ui/ConfirmDialog";
import { Dot } from "../../shared/ui/Dot";
import { Icon, PATHS } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";
import { LogoMark } from "../../shared/ui/Logo";
import { uploadAttachmentXhr, type AttachmentIn } from "./attachments";
import type { PendingImageFile } from "./Composer";
import { ErrorCard } from "./ErrorCard";
import type { InspectorTab } from "./Inspector";
import { apply, createStore, fromDetail, needsRefetch, progress, type Step, useSlice } from "./session-store";
import {
  Composer, Inspector, NowBar, PlanApprovalBanner, QuestionCard, StreamingBubble, ThinkingRow, Timeline,
} from "./view";

function readOnlyMessage(reason: string): string {
  switch (reason) {
    case "removed_from_lab":
      return "Read-only archive: you were removed from this lab. Your transcript and evidence remain viewable.";
    case "no_slice_assigned":
      return "Read-only session: no target slice is assigned in this lab yet. Wait for your supervisor or admin to assign targets.";
    case "ai_disabled":
      return "Read-only session: AI is currently disabled for your account in this lab.";
    case "permission_denied":
      return "Read-only session: you do not have permission to send messages here.";
    default:
      return "Read-only session: transcript and evidence remain viewable, but changes are disabled.";
  }
}

export default function Chat() {
  const { sessionId } = useParams();
  const { current } = useLabs();
  if (!sessionId) return <NewChat key={current?.id ?? "none"} />;
  return <Session key={sessionId} sessionId={sessionId} />;
}

// No session yet: one composer that creates the session on the first message and rolls back on failure.
function NewChat() {
  const { me } = useAuth();
  const { current } = useLabs();
  const nav = useNavigate();
  const store = useMemo(() => createStore("new"), []);
  const [busy, setBusy] = useState(false);
  const [modelId, setModelId] = useState("");
  const [error, setError] = useState("");

  const perms = useMyPermissions(me?.id, current?.id ?? null);
  const labRole = me ? (perms?.effective_role ?? effectiveRole(me.role, current?.role)) : null;
  const permsLoading = !!me && !!current && me.role !== "admin" && perms === null;
  const chatDeniedByPerms = !!perms && perms.effective["agent.chat"] === "none";
  const chatDeniedSource = perms?.sources?.["agent.chat"];
  const canChat = !!labRole && roleCanChat(labRole) && !chatDeniedByPerms && !permsLoading;
  const canChooseModels = !perms || perms.effective["models.choose"] !== "none";

  const start = async (
    text: string,
    uploaded: AttachmentIn[] = [],
    pendingFiles: PendingImageFile[] = [],
  ): Promise<boolean> => {
    if (!current || !canChat || busy) return false;
    setBusy(true);
    setError("");
    const { data, error: createErr } = await client.POST("/api/agent/sessions", {
      body: { lab_id: current.id, title: "", model_id: modelId },
    });
    if (createErr || !data) {
      setError(createErr ? problemText(createErr) : "Could not start session.");
      setBusy(false);
      return false;
    }

    const rollback = async (): Promise<void> => {
      await client.DELETE("/api/agent/sessions/{session_id}", {
        params: { path: { session_id: data.id } },
      }).catch(() => undefined);
    };

    const attachments: AttachmentIn[] = [...uploaded];
    try {
      for (const item of pendingFiles) {
        const out = await uploadAttachmentXhr(data.id, item.file, () => undefined);
        attachments.push({ ...out, alt: item.alt });
      }
    } catch (uploadErr) {
      await rollback();
      setError(uploadErr instanceof Error ? uploadErr.message : "Could not upload image attachment.");
      setBusy(false);
      return false;
    }

    const { error: msgErr } = await client.POST("/api/agent/sessions/{session_id}/messages", {
      params: { path: { session_id: data.id } },
      body: { text, attachments },
    });
    if (msgErr) {
      await rollback();
      setError(problemText(msgErr));
      setBusy(false);
      return false;
    }
    nav(`/chat/${data.id}`);
    return true;
  };

  const starters = [
    { tag: "Recon", title: "Map live services & gaps", prompt: "Inspect existing assets and coverage gaps in this lab, then propose a targeted recon plan." },
    { tag: "Web", title: "Audit web attack surface", prompt: "/web-recon Inspect web endpoints, headers, and JS bundles in this lab." },
    { tag: "Triage", title: "Summarize open high findings", prompt: "Summarize open critical and high findings with remediation priorities." },
    { tag: "Purple", title: "Run a purple-team exercise", prompt: "/purple-exercise Let's plan a scoped purple-team exercise with IOC tracking." },
  ];

  const emptyLabMsg = me?.role === "admin"
    ? <>No lab selected yet. Create a lab in <strong>Labs</strong> to begin.</>
    : me?.role === "student"
      ? "You’re not in any lab yet. Ask your supervisor to add you."
      : "No lab assigned yet. Ask an administrator to add you to a lab.";

  return (
    <div className="scroll col chat-hero-scroll">
      <div className="col hero-wrap chat-hero-wrap">
        <div className="hero-mark rise">
          <LogoMark height={48} />
        </div>
        <div className="col rise chat-hero-head">
          <h1 className="chat-hero-title">
            What should we test today?
          </h1>
          {current && <span className="scope mono">{current.name}</span>}
        </div>
        {error && (
          <div className="chat-w-full">
            <ErrorCard raw={error} defaultHeadline="Could not start session" isModelFailure={false} onDismiss={() => setError("")} />
          </div>
        )}
        {permsLoading ? (
          <p className="s13 t3 chat-center" aria-busy="true">Checking lab permissions…</p>
        ) : current && !canChat ? (
          <p className="s13 t3 chat-center">
            {chatDeniedSource === "empty_slice"
              ? <>No target slice is assigned in <strong>{current.name}</strong> yet. You have read-only access to your history until a supervisor assigns targets.</>
              : chatDeniedSource === "lab_permissions"
                ? <>AI is currently disabled for your account in <strong>{current.name}</strong>. Switch to a lab where you have agent access.</>
                : chatDeniedByPerms
                  ? <>Agent chat is disabled for your account in <strong>{current.name}</strong>. Ask an administrator to review your permissions.</>
                  : <>You have read-only access in <strong>{current.name}</strong>. Switch to a lab where you can run sessions.</>}
          </p>
        ) : (
          <Composer
            store={store}
            canChat={canChat && !!current}
            canConfigureModels={me?.role === "admin"}
            canChooseModels={canChooseModels}
            menuPlacement="down"
            busy={busy}
            showMode={false}
            labId={current?.id ?? null}
            modelId={modelId}
            onModelChange={setModelId}
            onSend={(t, att, pending) => start(t, att, pending)}
            onStop={() => {}}
            onResume={() => {}}
          />
        )}
        {current ? (
          canChat && (
            <div className="starter-grid rise">
              {starters.map((s) => (
                <button key={s.title} type="button" className="starter-card col" disabled={busy} onClick={() => void start(s.prompt)}>
                  <span className="s12 mono t3">{s.tag}</span>
                  <span className="b s13">{s.title}</span>
                </button>
              ))}
            </div>
          )
        ) : (
          <p className="s13 t3 chat-center">{emptyLabMsg}</p>
        )}
      </div>
    </div>
  );
}

function Session({ sessionId }: { sessionId: string }) {
  const { me } = useAuth();
  const { labs, current } = useLabs();
  const nav = useNavigate();
  const store = useMemo(() => createStore(sessionId), [sessionId]);
  const timer = useRef<number | undefined>(undefined);
  const manualInsp = useRef(false);
  const autoOpened = useRef(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const titleInputRef = useRef<HTMLInputElement>(null);
  const nearBottom = useRef(true);

  const labId = useSlice(store, (s) => s.labId);
  const title = useSlice(store, (s) => s.title) || "Session";
  const status = useSlice(store, (s) => s.status);
  const modelId = useSlice(store, (s) => s.modelId);
  const readOnly = useSlice(store, (s) => s.readOnly);
  const readOnlyReason = useSlice(store, (s) => s.readOnlyReason);
  const autonomyMode = useSlice(store, (s) => s.autonomyMode);
  const planRev = useSlice(store, (s) => s.planRev);
  const approvedRev = useSlice(store, (s) => s.approvedRev);
  const plan = useSlice(store, (s) => s.plan);
  const hasPlan = useSlice(store, (s) => !!s.plan && s.plan.phases.some((p) => p.tasks.length > 0));
  const msgCount = useSlice(store, (s) => s.messages.length);
  const streaming = useSlice(store, (s) => s.streaming);
  const stepCount = useSlice(store, (s) => s.steps.length);
  const awaitingApproval = hasPlan && planRev > (approvedRev ?? 0);
  const planProgress = progress(plan);

  const activeLabId = labId || current?.id || null;
  const perms = useMyPermissions(me?.id, activeLabId);
  const sessionLab = labs.find((l) => l.id === labId) ?? (labId ? null : current);
  const scopeName = sessionLab?.name ?? "";
  const labRole = me ? (perms?.effective_role ?? effectiveRole(me.role, sessionLab?.role)) : null;
  const permsLoading = !!me && !!activeLabId && me.role !== "admin" && perms === null;
  const chatDeniedByPerms = !!perms && perms.effective["agent.chat"] === "none";
  const canWrite = !!labRole && roleCanChat(labRole) && !readOnly && !chatDeniedByPerms && !permsLoading;
  const canChooseModels = !perms || perms.effective["models.choose"] !== "none";

  const [insp, setInsp] = useState(false);
  const [inspTab, setInspTab] = useState<InspectorTab>("plan");
  const [showJump, setShowJump] = useState(false);
  const [prefill, setPrefill] = useState<{ text: string; seq: number } | null>(null);
  const [editingTitle, setEditingTitle] = useState(false);
  const [titleDraft, setTitleDraft] = useState("");
  const [confirmKind, setConfirmKind] = useState<"archive" | "delete" | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [retrying, setRetrying] = useState(false);
  const renameDoneRef = useRef(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (editingTitle) titleInputRef.current?.focus();
  }, [editingTitle]);

  useEffect(() => () => {
    if (timer.current !== undefined) {
      window.clearTimeout(timer.current);
      timer.current = undefined;
    }
  }, []);

  const handlePrefill = useCallback((text: string): void => {
    setPrefill((prev) => ({ text, seq: (prev?.seq ?? 0) + 1 }));
  }, []);

  const saveTitle = useCallback((): void => {
    if (renameDoneRef.current) return;
    renameDoneRef.current = true;
    const next = titleDraft.trim();
    setEditingTitle(false);
    if (!next || next === title) return;
    setError("");
    void client.PATCH("/api/agent/sessions/{session_id}", {
      params: { path: { session_id: sessionId } },
      body: { title: next },
    }).then(({ data, error: err }) => {
      if (err) setError(problemText(err));
      else if (data) store.set({ ...store.get(), title: data.title });
    });
  }, [sessionId, store, title, titleDraft]);

  const toggleInsp = useCallback((): void => {
    manualInsp.current = true;
    setInsp((v) => !v);
  }, []);

  const openInsp = useCallback((): void => {
    manualInsp.current = true;
    setInsp(true);
  }, []);

  const openPlanPanel = useCallback((): void => {
    manualInsp.current = true;
    setInspTab("plan");
    setInsp(true);
  }, []);

  const togglePlanPanel = useCallback((): void => {
    manualInsp.current = true;
    if (insp && inspTab === "plan") {
      setInsp(false);
    } else {
      setInspTab("plan");
      setInsp(true);
    }
  }, [insp, inspTab]);

  const closeInsp = useCallback((): void => {
    manualInsp.current = true;
    setInsp(false);
  }, []);

  useEffect(() => {
    if (hasPlan && !autoOpened.current && !manualInsp.current && typeof window !== "undefined" && window.innerWidth >= 1120) {
      autoOpened.current = true;
      setInspTab("plan");
      setInsp(true);
    }
  }, [hasPlan]);

  useEffect(() => {
    const el = scrollRef.current;
    if (el && nearBottom.current) {
      el.scrollTop = el.scrollHeight;
    }
  }, [msgCount, streaming, stepCount]);

  const onScroll = (): void => {
    const el = scrollRef.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
    nearBottom.current = atBottom;
    setShowJump(!atBottom);
  };

  const jumpToBottom = (): void => {
    const el = scrollRef.current;
    if (!el) return;
    nearBottom.current = true;
    setShowJump(false);
    el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
  };

  const refetchRuns = useCallback(async (): Promise<void> => {
    const { data } = await client.GET("/api/agent/sessions/{session_id}/tool-runs", {
      params: { path: { session_id: sessionId }, query: { limit: 200 } },
    });
    if (!data) return;
    const prev = store.get();
    const prevById = new Map(prev.steps.map((st) => [st.id, st]));
    const steps: Step[] = data.items.map((r) => {
      const prevStep = prevById.get(r.id);
      const startedAt = r.status === "running"
        ? (r.created_at > 0 ? r.created_at : prevStep?.startedAt)
        : undefined;
      return {
        id: r.id,
        tool: r.tool,
        status: r.status,
        screenshotRef: r.screenshot_ref || prevStep?.screenshotRef || undefined,
        url: prevStep?.url || undefined,
        durationMs: r.duration_ms ?? undefined,
        error: r.error || undefined,
        flowId: r.flow_id ?? undefined,
        ...(startedAt !== undefined ? { startedAt } : {}),
        ...(r.created_at > 0 ? { createdAt: r.created_at } : {}),
      };
    });
    store.set({ ...prev, steps });
  }, [sessionId, store]);

  const refetch = useCallback(async (): Promise<void> => {
    const { data, error: err } = await client.GET("/api/agent/sessions/{session_id}", { params: { path: { session_id: sessionId } } });
    if (err) setError(problemText(err));
    else if (data) store.set(fromDetail(store.get(), data));
    await refetchRuns();
  }, [sessionId, store, refetchRuns]);

  useEffect(() => {
    let alive = true;
    void Promise.all([
      client.GET("/api/agent/sessions/{session_id}", { params: { path: { session_id: sessionId } } }),
      client.GET("/api/agent/sessions/{session_id}/tool-runs", {
        params: { path: { session_id: sessionId }, query: { limit: 200 } },
      }),
    ]).then(([sessionRes, runsRes]) => {
      if (!alive) return;
      if (sessionRes.error) { setError(problemText(sessionRes.error)); return; }
      let next = store.get();
      if (sessionRes.data) next = fromDetail(next, sessionRes.data);
      if (runsRes.data) {
        const steps: Step[] = runsRes.data.items.map((r) => {
          const startedAt = r.status === "running" && r.created_at > 0 ? r.created_at : undefined;
          return {
            id: r.id,
            tool: r.tool,
            status: r.status,
            screenshotRef: r.screenshot_ref || undefined,
            durationMs: r.duration_ms ?? undefined,
            error: r.error || undefined,
            flowId: r.flow_id ?? undefined,
            ...(startedAt !== undefined ? { startedAt } : {}),
            ...(r.created_at > 0 ? { createdAt: r.created_at } : {}),
          };
        });
        next = { ...next, steps };
      }
      store.set(next);
    });
    return () => { alive = false; };
  }, [sessionId, store]);

  const schedule = useCallback((): void => {
    if (timer.current !== undefined) return;
    timer.current = window.setTimeout(() => { timer.current = undefined; void refetch(); }, 150);
  }, [refetch]);

  // Skip WS subscription for Q4 read-only historical sessions.
  useLabEvents(readOnly ? null : (labId || null), {
    onEvent: (e) => {
      store.set(apply(store.get(), e));
      if (needsRefetch(e.kind)) schedule();
    },
    onReady: () => void refetch(),
    onResync: () => void refetch(),
  });

  const send = useCallback(async (text: string, attachments: AttachmentIn[] = []): Promise<boolean> => {
    if (readOnly) return false;
    setError("");
    const { error: err } = await client.POST("/api/agent/sessions/{session_id}/messages", {
      params: { path: { session_id: sessionId } },
      body: { text, attachments },
    });
    if (err) {
      setError(problemText(err));
      return false;
    }
    void refetch();
    return true;
  }, [readOnly, sessionId, refetch]);

  const stop = useCallback((): void => {
    if (readOnly) return;
    setError("");
    void client.POST("/api/agent/sessions/{session_id}/cancel", { params: { path: { session_id: sessionId } } })
      .then(({ error: err }) => { if (err) setError(problemText(err)); else void refetch(); });
  }, [readOnly, sessionId, refetch]);

  const resume = useCallback((): void => {
    if (readOnly) return;
    setError("");
    setRetrying(true);
    void client.POST("/api/agent/sessions/{session_id}/resume", { params: { path: { session_id: sessionId } } })
      .then(async ({ error: err }) => {
        if (err) {
          setError(problemText(err));
          return;
        }
        await refetch();
      })
      .catch(() => {
        setError("Could not resume the session.");
      })
      .finally(() => {
        setRetrying(false);
      });
  }, [readOnly, sessionId, refetch]);

  const approve = useCallback((rev: number): void => {
    if (readOnly) return;
    setError("");
    void client.POST("/api/agent/sessions/{session_id}/plan/approve", { params: { path: { session_id: sessionId } }, body: { rev } })
      .then(({ error: err }) => { if (err) setError(problemText(err)); void refetch(); }, () => void refetch());
  }, [readOnly, sessionId, refetch]);

  const change = useCallback((): void => {
    if (readOnly) return;
    setError("");
    void client.POST("/api/agent/sessions/{session_id}/plan/reopen", { params: { path: { session_id: sessionId } } })
      .then(({ error: err }) => { if (err) setError(problemText(err)); else void refetch(); });
  }, [readOnly, sessionId, refetch]);

  const requestPlanChange = useCallback((note: string): void => {
    if (readOnly) return;
    setError("");
    const needsReopen = store.get().approvedRev !== null;
    const reopenStep = needsReopen
      ? client.POST("/api/agent/sessions/{session_id}/plan/reopen", { params: { path: { session_id: sessionId } } })
      : Promise.resolve({ error: undefined });
    void reopenStep.then(({ error: err }) => {
      if (err) { setError(problemText(err)); return; }
      void send(`Please revise the plan: ${note}`);
    });
  }, [readOnly, sessionId, store, send]);

  const setModel = useCallback((nextModelId: string): void => {
    if (readOnly) return;
    setError("");
    void client.PATCH("/api/agent/sessions/{session_id}", {
      params: { path: { session_id: sessionId } },
      body: { model_id: nextModelId },
    }).then(({ error: err }) => { if (err) setError(problemText(err)); else void refetch(); });
  }, [readOnly, sessionId, refetch]);

  const compact = useCallback(async (): Promise<void> => {
    if (readOnly) return;
    setError("");
    const { error: err } = await client.POST("/api/agent/sessions/{session_id}/compact", {
      params: { path: { session_id: sessionId } },
    });
    if (err) setError(problemText(err));
    else await refetch();
  }, [readOnly, sessionId, refetch]);

  const runConfirmAction = useCallback(async (): Promise<void> => {
    if (!confirmKind) return;
    setConfirmBusy(true);
    setError("");
    if (confirmKind === "archive") {
      const { error: err } = await client.POST("/api/agent/sessions/{session_id}/archive", {
        params: { path: { session_id: sessionId } },
        body: { archived: true },
      });
      setConfirmBusy(false);
      setConfirmKind(null);
      if (err) setError(problemText(err));
      else nav("/chat");
      return;
    }
    const { error: err } = await client.DELETE("/api/agent/sessions/{session_id}", {
      params: { path: { session_id: sessionId } },
    });
    setConfirmBusy(false);
    setConfirmKind(null);
    if (err) setError(problemText(err));
    else nav("/chat");
  }, [confirmKind, sessionId, nav]);

  const headerAlert = status === "paused" ? "Paused" : status === "error" ? "Stopped on an error" : "";

  return (
    <div className="col chat-pane">
      <header className="top ln">
        {editingTitle && canWrite ? (
          <input
            ref={titleInputRef}
            className="in s13 chat-title-input"
            aria-label="Edit chat title"
            value={titleDraft}
            maxLength={80}
            onChange={(e) => setTitleDraft(e.target.value)}
            onBlur={saveTitle}
            onKeyDown={(e) => {
              if (e.key === "Enter") saveTitle();
              else if (e.key === "Escape") { renameDoneRef.current = true; setEditingTitle(false); }
            }}
          />
        ) : (
          <div className="row chat-title-row">
            <h1 className="b el chat-title-h1">{title}</h1>
            {canWrite && (
              <button
                type="button"
                className="ib chat-ib-sm"
                aria-label="Rename chat"
                title="Rename chat"
                onClick={() => { renameDoneRef.current = false; setTitleDraft(title); setEditingTitle(true); }}
              >
                <Icon path={PATHS.pencil} size={14} />
              </button>
            )}
          </div>
        )}
        {scopeName && <span className="scope mono hm">{scopeName}</span>}
        <span className="sp" />
        {headerAlert && (
          <span className="row chat-alert-row">
            <Dot state={status === "paused" ? "wait" : ""} />
            <span className={status === "error" ? "chat-alert-err" : "chat-alert-muted"}>{headerAlert}</span>
          </span>
        )}
        {canWrite && (
          <>
            <button
              type="button"
              className="btn g s12"
              aria-label="Archive chat"
              onClick={() => setConfirmKind("archive")}
            >
              Archive
            </button>
            <IconButton
              path={ICONS_EXTRA.trash}
              label="Delete chat"
              onClick={() => setConfirmKind("delete")}
            />
          </>
        )}
        {hasPlan && (
          <button
            type="button"
            className={`plan-toggle-btn${insp && inspTab === "plan" ? " on" : ""}${awaitingApproval ? " attn" : ""}`}
            aria-pressed={insp && inspTab === "plan"}
            onClick={togglePlanPanel}
          >
            <span className="sb">Plan</span>
            {planRev > 0 && <span className="mono t3 s12">Rev {planRev}</span>}
            <span className={`chip s12 num${awaitingApproval ? " warn" : " ac"}`}>
              {awaitingApproval ? "Needs approval" : `${planProgress.current}/${planProgress.total}`}
            </span>
          </button>
        )}
        <IconButton path={ICONS_EXTRA.panel} label="Toggle inspector panel" on={insp} onClick={toggleInsp} />
      </header>
      {readOnly && (
        <div className="ro-banner s13" role="status">
          {readOnlyMessage(readOnlyReason)}
        </div>
      )}
      <NowBar store={store} onOpen={openPlanPanel} />
      <div className="chat-split">
        <div className="col chat-main">
          <div ref={scrollRef} onScroll={onScroll} className="scroll chat-pane">
            <div className="conv">
              <Timeline
                store={store}
                sessionId={sessionId}
                canRetry={canWrite}
                retrying={retrying}
                onRetry={resume}
                onInspect={openInsp}
              />
              <StreamingBubble store={store} />
              <ThinkingRow store={store} />
              <QuestionCard store={store} onAnswer={canWrite ? send : () => {}} />
              <PlanApprovalBanner
                store={store}
                canApprove={canWrite}
                onOpenPlan={openPlanPanel}
                onApprove={approve}
              />
            </div>
          </div>
          <div className="composer-dock">
            {showJump && (
              <button type="button" className="jump-btn row" onClick={jumpToBottom} aria-label="Jump to latest">
                <Icon path={PATHS.down} size={14} /><span>Latest</span>
              </button>
            )}
            <div className="col chat-dock-inner">
              {error && (
                <ErrorCard raw={error} defaultHeadline="Request failed" isModelFailure={false} onDismiss={() => setError("")} />
              )}
              <Composer
                store={store}
                canChat={canWrite}
                canConfigureModels={me?.role === "admin"}
                canChooseModels={canChooseModels}
                labId={activeLabId}
                sessionId={sessionId}
                modelId={modelId}
                prefill={prefill}
                onModelChange={canWrite ? setModel : undefined}
                onSend={send}
                onStop={stop}
                onResume={resume}
              />
            </div>
          </div>
        </div>
        {insp && (
          <Inspector
            store={store}
            sessionId={sessionId}
            labId={activeLabId}
            labName={scopeName}
            autonomyMode={perms?.autonomy_mode ?? autonomyMode}
            autoApproveIntrusive={perms?.auto_approve_intrusive ?? false}
            effectivePermissions={perms?.effective}
            activeTab={inspTab}
            onTabChange={setInspTab}
            canApprove={canWrite}
            onApprove={approve}
            onChangePlan={change}
            onRequestPlanChange={canWrite ? requestPlanChange : undefined}
            onClose={closeInsp}
            onCompact={canWrite ? compact : undefined}
            onPrefill={canWrite ? handlePrefill : undefined}
          />
        )}
      </div>
      <ConfirmDialog
        open={confirmKind !== null}
        title={confirmKind === "delete" ? "Delete session?" : "Archive session?"}
        message={
          confirmKind === "delete"
            ? "This permanently removes this chat session and its messages."
            : "This moves the session out of your active list. You can review historical archives later."
        }
        confirmLabel={confirmKind === "delete" ? "Delete" : "Archive"}
        danger={confirmKind === "delete"}
        busy={confirmBusy}
        onConfirm={() => void runConfirmAction()}
        onCancel={() => setConfirmKind(null)}
      />
    </div>
  );
}
