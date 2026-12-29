// App shell: collapsible 240px sidebar with sliding .nav-ink active bar, 3 nav groups driven by
// labRole + /api/me/permissions, Lab switcher, bounded Sessions list with inline rename (ref focus),
// amber pendingRequests badge on collapsed Manage, and graceful live-events status indicator.

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";

import { client } from "../shared/api/client";
import type { components } from "../shared/api/schema";
import { initials } from "../shared/lib/format";
import { readStorage, writeStorage } from "../shared/lib/storage";
import { Avatar } from "../shared/ui/Avatar";
import { Button, IconButton } from "../shared/ui/Button";
import { Dot } from "../shared/ui/Dot";
import { Dropdown } from "../shared/ui/Dropdown";
import { Icon, PATHS } from "../shared/ui/Icon";
import { LogoLockup } from "../shared/ui/Logo";
import { ThemeMenu } from "../shared/ui/ThemeMenu";
import { useToast } from "../shared/ui/Toast";
import { useAuth } from "./AuthProvider";
import { canChatWithPermissions } from "./guard";
import { useLabEvents } from "./LabEventsProvider";
import { useLabs } from "./LabProvider";
import { ICONS, LABELS, effectiveRole, navGroupsFor } from "./nav";
import { useMyPermissions } from "./permissions";

type SessionRow = components["schemas"]["AgentSession"];

const SIDE_KEY = "autopwn.sidebar";
const MANAGE_KEY = "autopwn.nav.manage";
const VISIBLE_SESSIONS = 5;

function storedOpen(): boolean {
  return readStorage(SIDE_KEY) !== "closed";
}

function groupSessions(items: SessionRow[]): Array<{ label: string; items: SessionRow[] }> {
  const startToday = new Date();
  startToday.setHours(0, 0, 0, 0);
  const todaySec = startToday.getTime() / 1000;
  const yesterdaySec = todaySec - 86400;
  const today: SessionRow[] = [];
  const yesterday: SessionRow[] = [];
  const earlier: SessionRow[] = [];
  for (const s of items) {
    const ts = s.last_active_at || s.created_at;
    if (ts >= todaySec) today.push(s);
    else if (ts >= yesterdaySec) yesterday.push(s);
    else earlier.push(s);
  }
  return [
    { label: "Today", items: today },
    { label: "Yesterday", items: yesterday },
    { label: "Earlier", items: earlier },
  ].filter((g) => g.items.length > 0);
}

const sessionDot = (status: string): "run" | "wait" | "" =>
  status === "running" ? "run" : status === "waiting_user" || status === "awaiting_approval" || status === "paused" ? "wait" : "";

export default function Layout() {
  const { me, signOut } = useAuth();
  const { labs, current, setLabId } = useLabs();
  const toast = useToast();
  const nav = useNavigate();
  const loc = useLocation();
  const navRef = useRef<HTMLElement>(null);
  const renameInputRef = useRef<HTMLInputElement>(null);
  const [ink, setInk] = useState<{ y: number; h: number } | null>(null);
  const [sideOpen, setSideOpen] = useState<boolean>(storedOpen);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [manageOpen, setManageOpen] = useState<boolean>(() => readStorage(MANAGE_KEY) === "open");
  const [showAllSessions, setShowAllSessions] = useState(false);
  const [sessionsState, setSessionsState] = useState<{ labId: string | null; items: SessionRow[] }>({ labId: null, items: [] });
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyItems, setHistoryItems] = useState<SessionRow[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingTitle, setEditingTitle] = useState("");
  const [approvalsState, setApprovalsState] = useState<{ labId: string | null; count: number }>({ labId: null, count: 0 });
  const [pendingRequests, setPendingRequests] = useState(0);
  const [showReconnecting, setShowReconnecting] = useState(false);
  const [moved, setMoved] = useState(false);
  const triedMissingRef = useRef<Set<string>>(new Set());
  const renameDoneRef = useRef(false);
  const firstPath = useRef(loc.pathname);

  const labId = current?.id ?? null;
  const perms = useMyPermissions(me?.id, labId);
  const labRole = me ? (perms?.effective_role ?? effectiveRole(me.role, current?.role)) : null;
  const chatAllowed = !!labRole && canChatWithPermissions(labRole, perms);
  const approvalsAllowed = !!labRole && labRole !== "student";
  const requestsCap = perms?.effective["lab.approve"];
  const requestsAllowed = typeof requestsCap === "string" ? requestsCap !== "none" : me?.role === "admin";

  const sessions = useMemo(
    () => (sessionsState.labId === labId ? sessionsState.items : []),
    [sessionsState, labId],
  );
  const pendingApprovals = approvalsState.labId === labId ? approvalsState.count : 0;

  const groupsCfg = labRole ? navGroupsFor(labRole, perms) : [];
  const activeKey = loc.pathname.slice(1).split("/")[0] || "";
  const inManage = groupsCfg.some((g) => g.collapsible && g.items.includes(activeKey));
  const showManage = manageOpen || inManage;

  useEffect(() => {
    if (loc.pathname !== firstPath.current) setMoved(true);
  }, [loc.pathname]);

  useEffect(() => {
    if (editingId) renameInputRef.current?.focus();
  }, [editingId]);

  const toggleDesktopSide = (): void => {
    setSideOpen((prev) => {
      const next = !prev;
      writeStorage(SIDE_KEY, next ? "open" : "closed");
      return next;
    });
  };

  const toggleManage = (): void => {
    setManageOpen((prev) => {
      const next = !prev;
      writeStorage(MANAGE_KEY, next ? "open" : "closed");
      return next;
    });
  };

  const toggleHistory = (): void => {
    setHistoryOpen((prev) => {
      const next = !prev;
      if (next) {
        setHistoryLoading(true);
        void client.GET("/api/agent/sessions", { params: { query: { historical: true, limit: 25 } } })
          .then(({ data }) => {
            if (data?.items) setHistoryItems(data.items);
          })
          .catch(() => undefined)
          .finally(() => setHistoryLoading(false));
      }
      return next;
    });
  };

  const loadSessions = useCallback((): void => {
    if (!chatAllowed || !labId) return;
    void client.GET("/api/agent/sessions", { params: { query: { lab_id: labId, limit: 25 } } })
      .then(({ data }) => {
        if (data?.items) setSessionsState({ labId, items: data.items });
      })
      .catch(() => undefined);
  }, [chatAllowed, labId]);

  const loadApprovals = useCallback((): void => {
    if (!approvalsAllowed || !labId) return;
    void client.GET("/api/labs/{lab_id}/approvals", {
      params: { path: { lab_id: labId }, query: { status: "pending", limit: 50 } },
    })
      .then(({ data }) => {
        if (data?.items) setApprovalsState({ labId, count: data.items.length });
      })
      .catch(() => undefined);
  }, [approvalsAllowed, labId]);

  const loadRequests = useCallback((): void => {
    if (!requestsAllowed) return;
    void client.GET("/api/requests", { params: { query: { status: "pending" } } })
      .then(({ data }) => {
        if (Array.isArray(data)) setPendingRequests(data.length);
      })
      .catch(() => undefined);
  }, [requestsAllowed]);

  useEffect(() => {
    loadSessions();
    loadApprovals();
  }, [loadSessions, loadApprovals]);

  useEffect(() => {
    triedMissingRef.current.clear();
  }, [labId]);

  const activeSessionId = loc.pathname.startsWith("/chat/") ? loc.pathname.slice(6).split("/")[0] : "";
  useEffect(() => {
    if (!activeSessionId || !chatAllowed || !labId) return;
    if (sessions.some((s) => s.id === activeSessionId)) {
      triedMissingRef.current.delete(activeSessionId);
      return;
    }
    if (triedMissingRef.current.has(activeSessionId)) return;
    triedMissingRef.current.add(activeSessionId);
    loadSessions();
  }, [activeSessionId, chatAllowed, labId, sessions, loadSessions]);

  useEffect(loadRequests, [loc.pathname, loadRequests]);

  const live = useLabEvents(labId, {
    onEvent: (e) => {
      if (e.kind === "approvals.changed") {
        loadApprovals();
      } else if (e.kind === "session.updated") {
        const sid = typeof e.data.session === "string" ? e.data.session : "";
        const nextTitle = typeof e.data.title === "string" ? e.data.title : "";
        const nextStatus = typeof e.data.status === "string" ? e.data.status : "";
        if (sid && (nextTitle || nextStatus)) {
          setSessionsState((cur) => (
            cur.labId !== labId
              ? cur
              : {
                  labId,
                  items: cur.items.map((s) => (
                    s.id === sid ? { ...s, title: nextTitle || s.title, status: nextStatus || s.status } : s
                  )),
                }
          ));
        }
        loadSessions();
      }
    },
    onResync: () => {
      loadSessions();
      loadApprovals();
      loadRequests();
    },
  });

  // Grace period before showing "Reconnecting…" so healthy page loads never flash "Offline".
  useEffect(() => {
    if (!labId || live) {
      const clear = window.setTimeout(() => setShowReconnecting(false), 0);
      return () => window.clearTimeout(clear);
    }
    const timer = window.setTimeout(() => setShowReconnecting(true), 2500);
    return () => window.clearTimeout(timer);
  }, [labId, live]);

  // Slide .nav-ink indicator smoothly to the active route link inside <nav>.
  useLayoutEffect(() => {
    const el = navRef.current;
    if (!el) return;
    const place = (): void => {
      const active = el.querySelector<HTMLElement>('[aria-current="page"]');
      if (active) setInk({ y: active.offsetTop, h: active.offsetHeight });
      else setInk(null);
    };
    place();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(place);
    ro.observe(el);
    return () => ro.disconnect();
  }, [loc.pathname, showManage, sideOpen, mobileOpen, labRole]);

  if (!me) return null;

  const closeMobile = (): void => setMobileOpen(false);
  const shownSessions = showAllSessions ? sessions : sessions.slice(0, VISIBLE_SESSIONS);
  const groups = chatAllowed && labId ? groupSessions(shownSessions) : [];
  const hasSessions = groups.length > 0;

  const commitRename = (sessionId: string): void => {
    if (renameDoneRef.current) return;
    renameDoneRef.current = true;
    const next = editingTitle.trim();
    setEditingId(null);
    if (!next) return;
    void client.PATCH("/api/agent/sessions/{session_id}", {
      params: { path: { session_id: sessionId } },
      body: { title: next },
    }).then(({ data, error }) => {
      if (error || !data) { toast.push("Could not rename chat"); return; }
      setSessionsState((cur) => (
        cur.labId !== labId
          ? cur
          : { labId, items: cur.items.map((s) => (s.id === sessionId ? { ...s, title: data.title } : s)) }
      ));
      toast.push("Chat renamed");
    }).catch(() => toast.push("Could not rename chat"));
  };

  const navLink = (key: string) => (
    <NavLink key={key} to={`/${key}`} className={({ isActive }) => `ni${isActive ? " on" : ""}`} onClick={closeMobile}>
      <Icon path={ICONS[key] ?? ""} size={18} />
      <span className="sp el">{LABELS[key]}</span>
      {key === "approvals" && pendingApprovals > 0 && (
        <span className="badge" aria-label={`${pendingApprovals} pending approvals`}>{pendingApprovals}</span>
      )}
      {key === "requests" && pendingRequests > 0 && (
        <span className="badge-warn" aria-label={`${pendingRequests} pending requests`}>{pendingRequests}</span>
      )}
    </NavLink>
  );

  return (
    <div className="app">
      {mobileOpen && <div className="backdrop" onClick={closeMobile} aria-hidden="true" />}
      {!sideOpen && (
        <button type="button" className="menubtn-closed" aria-label="Open sidebar" onClick={toggleDesktopSide}>
          <Icon path={PATHS.sidebar} size={19} />
        </button>
      )}
      <div className={`shell${sideOpen ? "" : " closed"}`}>
        <aside className={`side${mobileOpen ? " open" : ""}`} aria-label="Main navigation">
          <div className="side-head">
            <button type="button" onClick={() => { nav(chatAllowed ? "/chat" : "/overview"); closeMobile(); }}
              aria-label="AutoPwn home" style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <LogoLockup height={24} />
            </button>
            <IconButton path={PATHS.sidebar} label="Collapse sidebar" onClick={toggleDesktopSide} />
          </div>

          {(labs.length > 0 || showReconnecting) && (
            <div className="side-lab col" style={{ gap: 6 }}>
              {labs.length > 1 && current ? (
                <Dropdown
                  ariaLabel="Active lab"
                  value={current.id}
                  options={labs.map((l) => [l.id, l.name] as const)}
                  onChange={setLabId}
                  className="dd"
                />
              ) : current ? (
                <div className="lab-pill">
                  <span className="dot run" aria-hidden="true" />
                  <span className="el sp">{current.name}</span>
                </div>
              ) : null}
              {showReconnecting && (
                <span className="live-pill" role="status" title="Live updates paused — API requests still work">
                  <span className="dot wait" aria-hidden="true" />Reconnecting…
                </span>
              )}
            </div>
          )}

          <nav ref={navRef} className={`side-nav scroll${hasSessions ? "" : " nav-fill"}`}>
            {ink && <span className="nav-ink" aria-hidden="true" style={{ height: ink.h, translate: `0 ${ink.y}px` }} />}
            {chatAllowed && (
              <button type="button" className="ni new-chat" onClick={() => { nav("/chat"); closeMobile(); }}>
                <Icon path={PATHS.plus} size={17} />
                <span className="sp">New session</span>
              </button>
            )}
            {groupsCfg.map((group) => {
              if (group.collapsible) {
                const showCollapsedReqBadge = !showManage && group.items.includes("requests") && pendingRequests > 0;
                return (
                  <div key={group.id}>
                    <button type="button" className="nav-grp-btn" aria-expanded={showManage} onClick={toggleManage}>
                      <span className="sp">{group.label}</span>
                      {showCollapsedReqBadge && (
                        <span className="badge-warn" aria-label={`${pendingRequests} pending requests`}>{pendingRequests}</span>
                      )}
                      <Icon path={showManage ? PATHS.down : PATHS.right} size={14} />
                    </button>
                    {showManage && group.items.map(navLink)}
                  </div>
                );
              }
              return (
                <div key={group.id}>
                  <div className="nav-grp-lbl">{group.label}</div>
                  {group.items.map(navLink)}
                </div>
              );
            })}
          </nav>

          {chatAllowed && labId && hasSessions && (
            <div className="side-sessions scroll">
              {groups.map((g) => (
                <div key={g.label}>
                  <div className="lab">{g.label}</div>
                  {g.items.map((s) => {
                    const dot = sessionDot(s.status);
                    if (editingId === s.id) {
                      return (
                        <input
                          ref={renameInputRef}
                          key={s.id}
                          className="in s12"
                          style={{ minHeight: 30, margin: "2px 0" }}
                          aria-label="Rename chat session"
                          value={editingTitle}
                          maxLength={80}
                          onChange={(e) => setEditingTitle(e.target.value)}
                          onBlur={() => commitRename(s.id)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") commitRename(s.id);
                            else if (e.key === "Escape") { renameDoneRef.current = true; setEditingId(null); }
                          }}
                        />
                      );
                    }
                    return (
                      <div key={s.id} className="sess-row">
                        <NavLink to={`/chat/${s.id}`} className={({ isActive }) => `ni sess${isActive ? " on" : ""}`} onClick={closeMobile}>
                          <span className="el sp">{s.title || "Untitled session"}</span>
                          {dot && <Dot state={dot} />}
                        </NavLink>
                        <button
                          type="button"
                          className="ib sess-act"
                          style={{ width: 24, height: 24 }}
                          aria-label={`Rename ${s.title || "session"}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            renameDoneRef.current = false;
                            setEditingId(s.id);
                            setEditingTitle(s.title || "");
                          }}
                        >
                          <Icon path={PATHS.pencil} size={13} />
                        </button>
                      </div>
                    );
                  })}
                </div>
              ))}
              {sessions.length > VISIBLE_SESSIONS && (
                <button type="button" className="btn g s12" style={{ width: "100%", marginTop: 6 }}
                  onClick={() => setShowAllSessions((v) => !v)}>
                  {showAllSessions ? "Show fewer chats" : `Show all (${sessions.length})`}
                </button>
              )}
            </div>
          )}

          <div className="side-history">
            <button
              type="button"
              className="nav-grp-btn hist-toggle"
              aria-expanded={historyOpen}
              onClick={toggleHistory}
            >
              <span className="sp">Historical archives</span>
              <Icon path={historyOpen ? PATHS.down : PATHS.right} size={14} />
            </button>
            {historyOpen && (
              <div className="hist-list scroll">
                {historyLoading ? (
                  <p className="s12 t3" style={{ padding: "4px 10px" }}>Loading archives…</p>
                ) : historyItems.length === 0 ? (
                  <p className="s12 t3" style={{ padding: "4px 10px" }}>No historical archives.</p>
                ) : historyItems.map((s) => (
                  <NavLink
                    key={s.id}
                    to={`/chat/${s.id}`}
                    className={({ isActive }) => `ni sess${isActive ? " on" : ""}`}
                    onClick={closeMobile}
                  >
                    <span className="el sp">{s.title || "Untitled session"}</span>
                    <span className="s12 t3">Read-only</span>
                  </NavLink>
                ))}
              </div>
            )}
          </div>

          <div className="who">
            <div className="row" style={{ gap: 8 }}>
              <ThemeMenu up />
              <button type="button" className="row sp" style={{ minWidth: 0, gap: 8 }} onClick={() => { nav("/profile"); closeMobile(); }}>
                <Avatar initials={initials(me.display_name || me.username)} />
                <span className="col" style={{ minWidth: 0, flex: 1 }}>
                  <span className="b s13 el" style={{ color: "var(--fg)" }}>{me.display_name || me.username}</span>
                  <span className="who-meta el">{labRole ?? me.role}</span>
                </span>
              </button>
            </div>
            <Button className="who-signout" onClick={() => void signOut()}>Sign out</Button>
          </div>
        </aside>

        <main className="main">
          {!sideOpen && (
            <header className="topbar">
              <LogoLockup height={22} />
              {current && <span className="scope">{current.name}</span>}
              {showReconnecting && (
                <span className="live-pill" role="status">
                  <span className="dot wait" aria-hidden="true" />Reconnecting…
                </span>
              )}
              <span className="sp" />
              <ThemeMenu />
              <button type="button" className="row" style={{ gap: 8 }} onClick={() => nav("/profile")} aria-label="Open profile">
                <span className="s13 hm">{me.display_name || me.username}</span>
                <Avatar initials={initials(me.display_name || me.username)} />
              </button>
            </header>
          )}
          <div className="mobile-bar">
            <IconButton path={PATHS.menu} label="Open navigation" className="burger" onClick={() => setMobileOpen((o) => !o)} />
            <LogoLockup height={20} />
            <span className="sp" />
            {showReconnecting && <span className="dot wait" title="Reconnecting…" aria-label="Reconnecting" />}
            <ThemeMenu />
          </div>
          <div className={`col sp${moved ? " page-wrap enter" : ""}`} style={{ minHeight: 0, overflow: "hidden" }}>
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
