# 00 · Overview & Core Principles

> **Status:** Implemented & released (`v3.0.0`). Curated architectural decisions (`G1`–`G98`) are summarized in [DECISIONS.md](DECISIONS.md).
>
> Architecture suite: **00 Overview** (this file) · [01 System & Layers](01-system.md) · [02 Data Model](02-data.md) · [03 API, Roles & Screens](03-api-and-roles.md) · [04 Agent, Proxy, Browser & MCP](04-agent.md).
> High-level summary: [docs/ARCHITECTURE.md](../ARCHITECTURE.md) · Deployment guide: [docs/DEPLOYMENT.md](../DEPLOYMENT.md).

## 1. What AutoPwn-AI Is

**AutoPwn-AI** is an automated, continuous penetration-testing platform with a chat-first AI agent built for isolated cyber ranges (`172.30.66.0/24`) and authorized security assessments.

1. **Automated 8-stage scan pipeline + separate reporting service (works without any LLM):** authorization & scope enforcement, host discovery, port & service enumeration, vulnerability scanning (`nmap`, `nuclei`, `httpx`, `katana`, `ffuf`, `tlsx`, `subfinder`, `dnsx`, `gau`), normalization & deduplication, safe validation, risk scoring (`CVSS × criticality × exposure`), and SHA-256 tamper-evident evidence storage, paired with a separate reporting & export service (Markdown, SARIF, ATT&CK, IOCs).
2. **Governance & result screens:** Overview, Findings, Scans, Assets, Approvals, Alerts, Reports, Labs, Members, Scope, Requests, Users, Models, Skills, Audit, and System.
3. **Chat-first AI pentest agent:** operates in server-enforced modes (`plan` → `execute` → `validate`) backed by an explicit approved task plan, two-tier active tool budget (`MAX_ACTIVE=18` + `activate_tools`), scope-enforcing `mitmproxy` (`ProxyGate`), isolated Pro-CDP Chromium browser, bidirectional multimodal vision, and an authenticated MCP server (`:8444`).

## 2. Capability Tiers

| Tier | Scope | Components |
|---|---|---|
| **A (Core)** | Automated 8-stage pipeline + reporting service, RBAC, audit chain, chat-first agent (`plan`/`execute`/`validate`), CLI scanner tools, full dashboard | `api`, `worker`, `beat`, `agent`, `postgres`, `redis` |
| **B (Proxy)** | Single network-level HTTP scope gate, HMAC run attribution, secret vaulting, live flow recording, Burp-style replay & intercept | `proxy` (`mitmproxy` + `ProxyGate` addon) |
| **C (Browser)** | Isolated Playwright Chromium with 7 consolidated Pro-CDP tools, DOM/network/storage/sources inspection, masked screenshots | `browser`, `browser-worker` on `agent_net` (`internal: true`) |
| **D (MCP)** | External agent access over PAT-authenticated Streamable HTTP reusing the exact same `toolkit`, RBAC, and `Policy.check` | `agent` (`:8444/mcp`, `mcp.server.Server`) |

## 3. Core Architectural Principles

1. **Single path to touch targets:** Only `worker` runs CLI scanners and only `proxy` forwards HTTP/browser traffic. `api` and `agent` never contact target hosts directly.
2. **Pipeline and dashboard work with zero LLM configured:** The AI agent sits on top of deterministic services and never blocks core scanning or reporting.
3. **Single authority (`Policy.check`):** Prompts and tool outputs never grant authority. Even if untrusted target content attempts prompt injection, the server permits only actions allowed by the user's effective permissions, lab rules, and active approved task.
4. **Modes and task contracts are enforced in code:** Tool classes (`read`, `session`, `touch`, `intrusive`) and task bindings (`tools`, resolved `targets`, `max_calls`) are validated server-side before queueing.
5. **Single source of truth:** One PostgreSQL 16 database (30 tables) with a single findings writer (`record_observations`) and content-addressed evidence files on disk.
6. **Mechanically enforced import boundaries:** `.importlinter` enforces 5 dependency contracts via `./tools/gate.sh` and GitHub Actions CI (`main` pushes and pull requests).
