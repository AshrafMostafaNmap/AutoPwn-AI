(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // ---------- Toast ----------
  let toastTimer = null;
  function showToast(msg) {
    const el = $("#toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2200);
  }

  // ---------- Theme Switcher ----------
  const themeBtn = $("#theme-toggle");
  const sunIcon = $("#theme-icon-sun");
  const moonIcon = $("#theme-icon-moon");

  function syncThemeUI(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", theme === "light" ? "#f7f8f8" : "#141716");
    if (sunIcon && moonIcon) {
      sunIcon.toggleAttribute("hidden", theme === "light");
      moonIcon.toggleAttribute("hidden", theme === "dark");
    }
    if (themeBtn) {
      themeBtn.setAttribute("aria-label", theme === "dark" ? "Switch to light theme" : "Switch to dark theme");
    }
  }

  syncThemeUI(document.documentElement.getAttribute("data-theme") || "dark");

  themeBtn?.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    syncThemeUI(next);
    try {
      localStorage.setItem("autopwn-site-theme", next);
    } catch (_) {}
  });

  // ---------- Mobile Menu ----------
  const menuToggle = $("#menu-toggle");
  const mobileDrawer = $("#mobile-drawer");

  menuToggle?.addEventListener("click", () => {
    const open = mobileDrawer.classList.toggle("open");
    menuToggle.setAttribute("aria-expanded", String(open));
  });

  $$("#mobile-drawer a").forEach((link) => {
    link.addEventListener("click", () => {
      mobileDrawer.classList.remove("open");
      menuToggle?.setAttribute("aria-expanded", "false");
    });
  });

  // ---------- Scroll-Spy Navigation ----------
  const navLinks = $$(".nav-links .nav-link");
  const observedSections = navLinks
    .map((a) => document.querySelector(a.getAttribute("href")))
    .filter(Boolean);

  if ("IntersectionObserver" in window && observedSections.length) {
    const spy = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          const id = "#" + entry.target.id;
          navLinks.forEach((a) => {
            if (a.getAttribute("href") === id) a.setAttribute("aria-current", "true");
            else a.removeAttribute("aria-current");
          });
        });
      },
      { rootMargin: "-30% 0px -60% 0px", threshold: 0 }
    );
    observedSections.forEach((sec) => spy.observe(sec));
    window.addEventListener(
      "scroll",
      () => {
        if (window.scrollY < 160) {
          navLinks.forEach((a) => a.removeAttribute("aria-current"));
        }
      },
      { passive: true }
    );
  }

  // ---------- Copy Buttons ----------
  async function copyText(text, btn) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      if (btn) {
        const label = btn.querySelector("span") || btn;
        const orig = label.textContent;
        btn.classList.add("copied");
        label.textContent = "Copied";
        setTimeout(() => {
          btn.classList.remove("copied");
          label.textContent = orig;
        }, 1600);
      }
      showToast("Copied to clipboard");
    } catch (_) {
      showToast("Copy failed — please select text manually");
    }
  }

  $$("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.getAttribute("data-copy-target"));
      if (target) copyText(target.textContent.trim(), btn);
    });
  });

  // ---------- Dashboard Preview Showcase + Lightbox ----------
  const PREVIEWS = {
    overview: {
      src: "./assets/overview-dark.png",
      alt: "AutoPwn-AI dark dashboard showing 24 open findings, severity breakdown, and an eight-scan critical and high trend",
      surface: "dark",
      svg: false,
      caption: "Overview (Dark): severity breakdown, 8-scan critical/high trend, open approvals, and alert counters."
    },
    audit: {
      src: "./assets/audit-light.png",
      alt: "AutoPwn-AI light dashboard showing verified hash-chained audit events with action and actor filters",
      surface: "light",
      svg: false,
      caption: "Audit Log (Light): hash-chained event history with actor/action filters, one-click chain verify, and NDJSON export."
    },
    verify: {
      src: "./assets/audit-check.svg",
      alt: "Animated audit hash-chain verification connecting events 126 through 128 and reporting Chain intact",
      surface: "dark",
      svg: true,
      caption: "Hash-Chain Integrity: each audit_events record cryptographically chains to the previous sequence entry."
    }
  };

  let activePreview = "overview";
  const showcaseStage = $("#showcase-stage");
  const showcaseImg = $("#showcase-img");
  const showcaseCaption = $("#showcase-caption");
  const lightbox = $("#preview-lightbox");
  const lightboxImg = $("#lightbox-img");
  const lightboxBody = $("#lightbox-body");
  const lightboxCaption = $("#lightbox-caption");

  function selectPreview(key) {
    const item = PREVIEWS[key];
    if (!item || !showcaseImg || !showcaseStage) return;
    activePreview = key;
    showcaseImg.src = item.src;
    showcaseImg.alt = item.alt;
    showcaseStage.setAttribute("data-surface", item.surface);
    showcaseStage.classList.toggle("svg-stage", item.svg);
    if (showcaseCaption) showcaseCaption.textContent = item.caption;
    $$("[data-preview]").forEach((btn) => {
      btn.setAttribute("aria-selected", String(btn.getAttribute("data-preview") === key));
    });
  }

  $$("[data-preview]").forEach((btn) => {
    btn.addEventListener("click", () => selectPreview(btn.getAttribute("data-preview")));
  });

  function openLightbox() {
    const item = PREVIEWS[activePreview];
    if (!lightbox || !item) return;
    lightboxImg.src = item.src;
    lightboxImg.alt = item.alt;
    lightboxBody.setAttribute("data-surface", item.surface);
    lightboxCaption.textContent = item.caption;
    if (typeof lightbox.showModal === "function") lightbox.showModal();
  }

  $("#open-lightbox")?.addEventListener("click", openLightbox);
  showcaseStage?.addEventListener("click", openLightbox);
  showcaseStage?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      openLightbox();
    }
  });
  $("#close-lightbox")?.addEventListener("click", () => lightbox?.close());
  lightbox?.addEventListener("click", (e) => {
    if (e.target === lightbox) lightbox.close();
  });

  // ---------- Interactive Agent Modes Simulator ----------
  const MODES = {
    plan: {
      sessionTitle: "session #42 · mode=plan (computed server-side)",
      stateBadge: "Zero target contact",
      role: "Inspect existing PostgreSQL assets, prior findings, and scan coverage; clarify ambiguity and draft a structured multi-phase task plan (max 12 tasks).",
      allowed: ["read tools (13)", "ask_user", "propose_plan"],
      blocked: ["Any target contact (even ping)", "nmap / nuclei / http_request", "browser_*", "intrusive validators"],
      gate: "No approval needed while read-only. Target execution cannot start until the session owner approves the exact plan revision (stale approvals fail with HTTP 409 plan_changed).",
      isolation: "Rebuilt 8,000-char compact state block from PostgreSQL + conversation history.",
      entries: [
        {
          kind: "normal",
          meta: ["tool · read", "0.4 s"],
          title: "list_assets(lab_id='cyber-range') + list_findings()",
          code: "Resolved slice: 172.30.66.10/32 (web01). Found 3 open services, 0 validated findings."
        },
        {
          kind: "denied",
          meta: ["server guard · blocked", "HTTP 403"],
          title: "Simulated prompt injection attempted nmap('172.30.66.10')",
          code: "DENIED: mode=plan forbids Klass.TOUCH tools. Propose and approve a task plan first."
        },
        {
          kind: "approved",
          meta: ["plan rev 1 · awaiting owner approval", "3 tasks"],
          title: "propose_plan([Recon -> Detect -> Validate])",
          code: "Task #1 [Recon]:   tools=[nmap, httpx]   targets=[172.30.66.10] max_calls=4\nTask #2 [Detect]:  tools=[nuclei]        targets=[172.30.66.10] max_calls=3\nTask #3 [Validate]: tools=[validate_finding] klass=intrusive (requires supervisor)"
        }
      ]
    },
    execute: {
      sessionTitle: "session #42 · mode=execute (Task #2 active)",
      stateBadge: "Pinned task contract",
      role: "Execute ONLY the single active approved task. After approval, the agent cannot mutate tools, targets, klass, or max_calls without reopening a new plan revision.",
      allowed: ["read tools", "update_task", "record_agent_finding", "current task's pinned touch tools"],
      blocked: ["Tools not listed on active task", "Unpinned targets / IPs outside lab ∩ slice", "Unapproved intrusive calls"],
      gate: "Single owner approval per plan revision (or authorized cyber_range_auto). Closing a touch task as done requires at least one successful linked tool_run.",
      isolation: "State block + active task + prior task summaries. Tool output > 4 KB spills to SHA-256 artifacts wrapped in randomized anti-injection envelopes.",
      entries: [
        {
          kind: "approved",
          meta: ["Policy.check · 6/6 gates PASS", "ProxyGate HMAC"],
          title: "nuclei(target='172.30.66.10', tags=['cve', 'exposure'])",
          code: "Resolved IP 172.30.66.10 ∈ (lab ∩ slice). Task budget: 1/3 calls used.\nMatched CVE-2021-41773 on web01:80 -> artifact sha256:9f3ac1...c41e"
        },
        {
          kind: "denied",
          meta: ["ProxyGate · unconditional SSRF guard", "HTTP 403"],
          title: "Target redirect pointed to http://169.254.169.254/latest/meta-data/",
          code: "BLOCKED: IMDS / loopback / link-local addresses are unconditionally denied on every redirect (ADR G27/G98)."
        },
        {
          kind: "normal",
          meta: ["Klass.SESSION · inline", "recorded"],
          title: "record_agent_finding(title='Apache 2.4.49 path traversal', evidence='9f3ac1...')",
          code: "Persisted via single findings writer (record_observations) with content-addressed proof."
        }
      ]
    },
    validate: {
      sessionTitle: "session #42 · mode=validate (Independent check)",
      stateBadge: "Supervisor approval gate",
      role: "Independently confirm or refute a recorded finding without executor bias, using curated safe validators under explicit approval.",
      allowed: ["read tools", "update_task", "record_agent_finding", "validate_finding"],
      blocked: ["New host discovery", "Unrelated touch tools", "Arbitrary shell commands or exploitation"],
      gate: "Supervisor or admin approves intrusive validation per target in supervised labs (or authorized cyber_range_auto + auto_approve_intrusive). Policy.check stays mandatory.",
      isolation: "State block + target finding & SHA-256 evidence ONLY — stripped of executor reasoning bias.",
      entries: [
        {
          kind: "normal",
          meta: ["approval #89 · supervised lab", "approved by supervisor01"],
          title: "Supervisor reviewed scope & approved validate_finding on 172.30.66.10",
          code: "Audit event #129 appended to tamper-evident hash chain (actor=supervisor01)."
        },
        {
          kind: "approved",
          meta: ["validator · safe read-only check", "confirmed"],
          title: "validate_finding(finding_id='F-0142')",
          code: "Independent HTTP probe via ProxyGate reproduced status=200 with deterministic signature.\nFinding state updated: Detected -> Validated (risk score 6.9)."
        },
        {
          kind: "normal",
          meta: ["exports ready", "SHA-256 verified"],
          title: "Ready for Markdown report, SARIF 2.1.0 & ATT&CK Navigator export",
          code: "All evidence hashes and audit chain links verified intact."
        }
      ]
    }
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function renderMode(modeKey) {
    const data = MODES[modeKey];
    const details = $("#mode-details");
    const consoleBody = $("#sim-console-body");
    if (!data || !details || !consoleBody) return;

    $$("[data-mode]").forEach((b) => {
      b.setAttribute("aria-selected", String(b.getAttribute("data-mode") === modeKey));
    });

    $("#sim-session-title").textContent = data.sessionTitle;
    $("#sim-state-badge").textContent = data.stateBadge;

    details.innerHTML = "";

    const addRow = (label, contentNode) => {
      const row = el("div", "kv-row");
      row.appendChild(el("dt", "kv-label", label));
      const dd = el("dd", "kv-value");
      dd.appendChild(contentNode);
      row.appendChild(dd);
      details.appendChild(row);
    };

    addRow("Server Role", document.createTextNode(data.role));

    const allowWrap = el("div", "pill-list");
    data.allowed.forEach((t) => allowWrap.appendChild(el("span", "pill-allow", t)));
    addRow("Allowed Tools", allowWrap);

    const blockWrap = el("div", "pill-list");
    data.blocked.forEach((t) => blockWrap.appendChild(el("span", "pill-block", t)));
    addRow("Hard-Blocked Server-Side", blockWrap);

    addRow("Approval Gate", document.createTextNode(data.gate));
    addRow("Context Isolation", document.createTextNode(data.isolation));

    consoleBody.innerHTML = "";
    data.entries.forEach((entry) => {
      const card = el("div", "sim-entry" + (entry.kind === "normal" ? "" : " " + entry.kind));
      const meta = el("div", "sim-entry-meta");
      meta.appendChild(el("span", "", entry.meta[0]));
      meta.appendChild(el("span", "", entry.meta[1]));
      card.appendChild(meta);
      card.appendChild(el("div", "sim-entry-title", entry.title));
      card.appendChild(el("pre", "sim-entry-code", entry.code));
      consoleBody.appendChild(card);
    });
  }

  $$("[data-mode]").forEach((btn) => {
    btn.addEventListener("click", () => renderMode(btn.getAttribute("data-mode")));
  });
  renderMode("plan");

  // ---------- Interactive Container & Network Topology Inspector ----------
  const NODES = {
    api: {
      title: "api",
      subtitle: "FastAPI HTTPS :8443, React SPA hosting, Auth/RBAC, WebSocket & SSE",
      mem: "512m default · 512m elastic",
      networks: ["backend (no outbound NAT)"],
      privileges: "Non-root uid/gid 10001 · cap_drop: ALL · no-new-privileges: true",
      mounts: "autopwn_llm:/data/llm (rw for admin Models UI), autopwn_evidence, autopwn_tls, autopwn_skills",
      invariant: "Zero scanners and zero LLM provider calls. Never imports sqlalchemy, autopwn.db, or litellm directly, and never returns or logs LLM API keys."
    },
    beat: {
      title: "beat",
      subtitle: "Celery Beat periodic scheduler, expiry & stranded run recovery",
      mem: "256m default · 256m elastic",
      networks: ["backend (no outbound NAT)"],
      privileges: "Non-root uid/gid 10001 · cap_drop: ALL · least-privilege autopwn_beat DB role",
      mounts: "No LLM keys, no TLS private keys, no target network access",
      invariant: "Runs scheduled scans, expires risk acceptances and stale approvals, and recovers stranded background agent wakeups without touching targets."
    },
    postgres: {
      title: "postgres & redis",
      subtitle: "PostgreSQL 16.16 (30 tables) + Redis 7.4.11 (requirepass, noeviction)",
      mem: "512m + 256m default · 768m + 256m elastic",
      networks: ["backend + 127.0.0.1 loopback only"],
      privileges: "Per-service least-privilege roles (autopwn_worker/beat/agent/proxy/browser)",
      mounts: "Persistent named volumes; 01-roles.sql enforces REVOKE UPDATE/DELETE/TRUNCATE on audit_events",
      invariant: "Immutable BEFORE UPDATE OR DELETE trigger guards audit_events; Redis enforces 128 MB maxmemory with noeviction so Celery jobs never silently vanish."
    },
    agent: {
      title: "agent",
      subtitle: "pydantic-ai-slim v2 turn loop, LiteLLM failover/vision & MCP server (:8444)",
      mem: "1280m default · 1536m elastic",
      networks: ["egress (gw_priority: 100)", "backend"],
      privileges: "Non-root uid/gid 10001 · cap_drop: ALL · autopwn_agent DB role",
      mounts: "autopwn_llm:/data/llm:ro (read-only directory mount)",
      invariant: "Never attached to agent_net or lab. Can reach external LLM APIs via egress, but can never contact target hosts or execute CLI scanners directly."
    },
    proxy: {
      title: "proxy (ProxyGate)",
      subtitle: "mitmproxy 12 addon enforcing HTTP/HTTPS scope, HMAC auth & secret vault",
      mem: "512m default · 512m elastic",
      networks: ["backend", "agent_net", "+ lab (with --with-lab)", "+ optional egress (ADR G98)"],
      privileges: "Non-root uid/gid 10001 · cap_drop: ALL · autopwn_proxy DB role",
      mounts: "autopwn_vaults, autopwn_proxy (CA & flow telemetry)",
      invariant: "Single-resolve IP scope check (lab ∩ slice) on every request and redirect; unconditionally returns 403 for IMDS (169.254.0.0/16), loopback, unspecified, and link-local IPs."
    },
    browser: {
      title: "browser",
      subtitle: "Isolated Playwright 1.66.1 Chromium remote server",
      mem: "2048m default · 3072m elastic · shm_size: 1gb",
      networks: ["agent_net (internal: true ONLY)"],
      privileges: "Non-root pwuser · init: true (reaps zombie processes) · cap_drop: ALL",
      mounts: "Zero DB credentials, zero Redis access, zero host filesystem mounts",
      invariant: "Completely air-gapped from backend and the public internet. Every single HTTP/WebSocket request is forced through ProxyGate."
    },
    "browser-worker": {
      title: "browser-worker",
      subtitle: "Thread-affine WarmSessionPool consuming the 7 consolidated Pro-CDP tools",
      mem: "512m default · 512m elastic",
      networks: ["backend", "agent_net"],
      privileges: "Non-root uid/gid 10001 · cap_drop: ALL · autopwn_browser DB role",
      mounts: "autopwn_evidence (masked screenshots & artifacts)",
      invariant: "Never attached to egress or lab. Enforces hard external wall-clock aborts on runaway JS evaluate() loops and masks password/OTP fields before screenshot capture."
    },
    worker: {
      title: "worker",
      subtitle: "Celery consumer executing the 8-stage scan pipeline & curated CLI tools",
      mem: "768m default · 2048m elastic · GOMEMLIMIT tuned",
      networks: ["host (reaches authorized targets / 172.30.66.0/24)"],
      privileges: "setpriv -> uid/gid 10001, ambient NET_RAW/NET_ADMIN only, stripped bounding set",
      mounts: "HOME=/data · XDG_CONFIG_HOME=/data/.config · SHA-256 verified Go scanner binaries & pinned nuclei-templates",
      invariant: "Only container importing autopwn.pipeline and autopwn.adapters. Drops root immediately via setpriv before starting Celery; zero setcap binaries in image."
    }
  };

  function renderNode(key) {
    const n = NODES[key];
    const details = $("#topo-details");
    if (!n || !details) return;

    $$(".topo-node").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.getAttribute("data-node") === key));
    });

    $("#topo-title").textContent = n.title;
    $("#topo-subtitle").textContent = n.subtitle;
    $("#topo-mem").textContent = n.mem;

    details.innerHTML = "";
    const add = (label, nodeOrText) => {
      const row = el("div", "kv-row");
      row.appendChild(el("dt", "kv-label", label));
      const dd = el("dd", "kv-value");
      if (typeof nodeOrText === "string") dd.textContent = nodeOrText;
      else dd.appendChild(nodeOrText);
      row.appendChild(dd);
      details.appendChild(row);
    };

    const netWrap = el("div", "pill-list");
    n.networks.forEach((net) => netWrap.appendChild(el("span", "pill-allow", net)));
    add("Docker Networks", netWrap);
    add("Privileges & Hardening", n.privileges);
    add("Mounts & Secrets", n.mounts);
    add("Security Invariant", n.invariant);
  }

  $$(".topo-node").forEach((btn) => {
    btn.addEventListener("click", () => renderNode(btn.getAttribute("data-node")));
  });
  renderNode("api");

  // ---------- Interactive RBAC Matrix Filter ----------
  const ROLE_INFO = {
    all: "Select any role above to highlight its exact permissions across platform administration, lab management, scanning, AI chat, and tamper-evident audit verification.",
    admin: "admin (Global Superuser · ADR G93): Full access across all labs, platform users, granular account-wide permission overrides, LLM provider keys/budgets, system health, and chat agent.",
    supervisor: "supervisor (Instructor / Team Lead): Manages students, individual & bulk CSV target slices, findings sign-off, approvals, scans, reports, and AI chat strictly within assigned labs.",
    viewer: "viewer (Auditor / Stakeholder): Strictly read-only across all mutations (mutating permission overrides return HTTP 400; own password rotation stays self-service). Can verify the audit hash chain and download reports.",
    student: "student (Trainee / Scoped Operator): Strictly constrained to lab ∩ slice. New memberships default to an empty read-only slice (student_slice_policy: 'isolated') until a supervisor assigns targets."
  };

  function selectRole(role) {
    $$(".role-btn").forEach((b) => {
      b.setAttribute("aria-pressed", String(b.getAttribute("data-role") === role));
    });
    const callout = $("#role-callout");
    if (callout) callout.textContent = ROLE_INFO[role] || ROLE_INFO.all;

    $$("#rbac-table [data-col]").forEach((cell) => {
      const col = cell.getAttribute("data-col");
      cell.classList.remove("dim", "focus");
      if (role !== "all") {
        if (col === role) cell.classList.add("focus");
        else cell.classList.add("dim");
      }
    });
  }

  $$(".role-btn").forEach((btn) => {
    btn.addEventListener("click", () => selectRole(btn.getAttribute("data-role")));
  });

  // ---------- Interactive Deployment Configurator ----------
  const PROFILES = {
    interactive: {
      summary: "Guided interactive setup wizard: pick University or Security Team, auto-detect LAN IP or supply a domain, tune 4/8/10 GB memory caps automatically, and pull multi-arch GHCR images.",
      termLabel: "bash · Interactive Guided Wizard (Ubuntu / Debian / RHEL / openSUSE)",
      editable: false
    },
    university: {
      summary: "Non-interactive classroom deployment: core stack + isolated Pro-CDP browser & ProxyGate + 172.30.66.0/24 cyber range (Web, FTP, SSH, Redis, DB, OWASP Juice Shop).",
      termLabel: "bash · University / Classroom Cyber Range",
      editable: true,
      defaults: { seed: true, autostart: true, firewall: true, egress: false, build: false, domain: "" }
    },
    team: {
      summary: "Clean production deployment for small security teams: core stack + Pro-CDP browser & ProxyGate with zero vulnerable demo containers.",
      termLabel: "bash · Small Security Team (Zero Demo Containers)",
      editable: true,
      defaults: { seed: false, autostart: true, firewall: true, egress: false, build: false, domain: "autopwn.corp.local" }
    },
    offline: {
      summary: "Air-gapped university or lab installation: pack all required Docker images + git bundle with SHA256SUMS on an online host, verify checksums, and install with zero internet access.",
      termLabel: "bash · Air-Gapped Pack & Offline Install",
      editable: false
    }
  };

  let activeProfile = "interactive";
  const optSeed = $("#opt-seed-lab");
  const optAutostart = $("#opt-autostart");
  const optFirewall = $("#opt-firewall");
  const optEgress = $("#opt-egress");
  const optBuild = $("#opt-build");
  const optDomain = $("#opt-domain");
  const flagControls = $("#flag-controls");

  function sanitizeDomain(raw) {
    return (raw || "").trim().replace(/[^a-zA-Z0-9.-]/g, "");
  }

  function updateDeployCommand() {
    const out = $("#deploy-command");
    const summary = $("#deploy-summary");
    const label = $("#deploy-term-label");
    const cfg = PROFILES[activeProfile];
    if (!out || !cfg) return;

    summary.textContent = cfg.summary;
    label.textContent = cfg.termLabel;

    if (flagControls) {
      flagControls.style.display = cfg.editable ? "flex" : "none";
    }

    const wrapSeed = $("#wrap-seed");
    if (wrapSeed) {
      const isUni = activeProfile === "university";
      wrapSeed.style.display = isUni ? "inline-flex" : "none";
    }

    if (activeProfile === "interactive") {
      out.textContent = "curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | bash";
      return;
    }

    if (activeProfile === "offline") {
      out.textContent = [
        "# 1. On an internet-connected machine with profile images pulled:",
        "./tools/pack_release.sh ./autopwn-release --profile university",
        "",
        "# 2. On the air-gapped server (after copying ./autopwn-release):",
        "cd autopwn-release && sha256sum -c SHA256SUMS",
        "bash install.sh --server --from ./autopwn.bundle --offline-images ./images.tar.gz --with-lab --with-proxy"
      ].join("\n");
      return;
    }

    const flags = ["--profile", activeProfile];
    if (activeProfile === "university" && optSeed?.checked) flags.push("--seed-lab");
    const domain = sanitizeDomain(optDomain?.value);
    if (domain) flags.push("--domain", domain);
    if (optAutostart?.checked) flags.push("--autostart");
    if (optFirewall?.checked) flags.push("--open-firewall");
    if (optEgress?.checked) flags.push("--with-proxy-egress");
    if (optBuild?.checked) flags.push("--build");
    flags.push("--non-interactive");

    out.textContent =
      "curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | \\\n" +
      "  bash -s -- " + flags.join(" ");
  }

  function selectProfile(key) {
    if (!PROFILES[key]) return;
    activeProfile = key;
    $$("[data-profile]").forEach((b) => {
      b.setAttribute("aria-selected", String(b.getAttribute("data-profile") === key));
    });
    const d = PROFILES[key].defaults;
    if (d) {
      if (optSeed) optSeed.checked = d.seed;
      if (optAutostart) optAutostart.checked = d.autostart;
      if (optFirewall) optFirewall.checked = d.firewall;
      if (optEgress) optEgress.checked = d.egress;
      if (optBuild) optBuild.checked = d.build;
      if (optDomain) optDomain.value = d.domain;
    }
    updateDeployCommand();
  }

  $$("[data-profile]").forEach((btn) => {
    btn.addEventListener("click", () => selectProfile(btn.getAttribute("data-profile")));
  });

  [optSeed, optAutostart, optFirewall, optEgress, optBuild].forEach((input) => {
    input?.addEventListener("change", updateDeployCommand);
  });
  optDomain?.addEventListener("input", updateDeployCommand);
  updateDeployCommand();

  // ---------- Walkthrough Video Player & Interactive Chapters ----------
  const walkthroughVideo = $("#walkthrough-video");
  const playOverlay = $("#video-play-overlay");
  const timeBadge = $("#video-time-badge");
  const chapterButtons = $$(".chapter-btn");
  const speedButtons = $$(".speed-btn");

  function fmtTime(sec) {
    const s = Math.max(0, Math.floor(Number.isFinite(sec) ? sec : 0));
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return `${m}:${rem < 10 ? "0" : ""}${rem}`;
  }

  function syncActiveChapter(currentSec) {
    if (!chapterButtons.length) return;
    let activeIdx = 0;
    chapterButtons.forEach((btn, idx) => {
      const start = parseFloat(btn.getAttribute("data-seek") || "0");
      if (currentSec + 0.35 >= start) activeIdx = idx;
    });
    chapterButtons.forEach((btn, idx) => {
      btn.setAttribute("aria-current", String(idx === activeIdx));
    });
  }

  if (walkthroughVideo) {
    const updateBadge = () => {
      if (!timeBadge) return;
      const dur = Number.isFinite(walkthroughVideo.duration) && walkthroughVideo.duration > 0 ? walkthroughVideo.duration : 69;
      timeBadge.textContent = `${fmtTime(walkthroughVideo.currentTime)} / ${fmtTime(dur)}`;
    };

    playOverlay?.addEventListener("click", () => {
      playOverlay.classList.add("is-hidden");
      const p = walkthroughVideo.play();
      if (p && typeof p.catch === "function") p.catch(() => undefined);
    });

    walkthroughVideo.addEventListener("play", () => {
      playOverlay?.classList.add("is-hidden");
    });

    walkthroughVideo.addEventListener("ended", () => {
      playOverlay?.classList.remove("is-hidden");
    });

    walkthroughVideo.addEventListener("loadedmetadata", updateBadge);
    walkthroughVideo.addEventListener("timeupdate", () => {
      updateBadge();
      syncActiveChapter(walkthroughVideo.currentTime);
    });

    chapterButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = parseFloat(btn.getAttribute("data-seek") || "0");
        walkthroughVideo.currentTime = target;
        syncActiveChapter(target);
        updateBadge();
        playOverlay?.classList.add("is-hidden");
        const p = walkthroughVideo.play();
        if (p && typeof p.catch === "function") p.catch(() => undefined);
      });
    });

    speedButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const rate = parseFloat(btn.getAttribute("data-speed") || "1");
        walkthroughVideo.playbackRate = rate;
        speedButtons.forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
      });
    });
  }

  // ---------- Optional Live GitHub Metadata (Graceful Fallback) ----------
  const CACHE_KEY = "autopwn-gh-meta-v1";
  function applyGhMeta(meta) {
    if (!meta) return;
    if (typeof meta.stars === "number" && meta.stars > 0) {
      const starEl = $("#gh-stars");
      if (starEl) {
        starEl.textContent = "★ " + meta.stars.toLocaleString();
        starEl.hidden = false;
      }
    }
    if (meta.tag && /^v\d+\.\d+\.\d+/.test(meta.tag)) {
      const pill = $("#release-pill");
      if (pill) pill.textContent = meta.tag;
    }
  }

  async function hydrateGhMeta() {
    try {
      const cached = sessionStorage.getItem(CACHE_KEY);
      if (cached) {
        const parsed = JSON.parse(cached);
        if (Date.now() - parsed.ts < 15 * 60 * 1000) {
          applyGhMeta(parsed);
          return;
        }
      }
      const [repoRes, relRes] = await Promise.all([
        fetch("https://api.github.com/repos/AshrafMostafaNmap/AutoPwn-AI", { headers: { Accept: "application/vnd.github+json" } }),
        fetch("https://api.github.com/repos/AshrafMostafaNmap/AutoPwn-AI/releases/latest", { headers: { Accept: "application/vnd.github+json" } })
      ]);
      const meta = { ts: Date.now() };
      if (repoRes.ok) {
        const repo = await repoRes.json();
        meta.stars = repo.stargazers_count;
      }
      if (relRes.ok) {
        const rel = await relRes.json();
        meta.tag = rel.tag_name;
      }
      applyGhMeta(meta);
      sessionStorage.setItem(CACHE_KEY, JSON.stringify(meta));
    } catch (_) {
      // Static defaults remain visible when offline or rate-limited.
    }
  }

  hydrateGhMeta();
})();
