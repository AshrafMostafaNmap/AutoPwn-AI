<picture><source media="(prefers-color-scheme: dark)" srcset="design/logo/lockup-dark.svg"><img src="design/logo/lockup.svg" alt="AutoPwn-AI" width="320"></picture>

# AutoPwn-AI

**Automated, continuous penetration-testing platform** with a chat-first AI agent, isolated Pro-CDP browser & Burp-style `ProxyGate`, bidirectional multimodal vision, granular RBAC, and one-command deployment for **universities** and **small security teams**.

Licensed under the [MIT License](LICENSE). Pre-built multi-arch container images (`linux/amd64` and `linux/arm64`) are published to GHCR on every release.

> **Authorized Use Only:** AutoPwn-AI executes real security scans and browser traffic. Run it strictly against systems you own or have written authorization to test (by default the isolated `172.30.66.0/24` cyber range). See [SECURITY.md](SECURITY.md).

---

## One-Command Quick Start

Run on any Linux server (`Ubuntu`/`Debian`, `RHEL`/`Rocky`/`Alma`/`Fedora`, or `openSUSE`, `x86_64` or `arm64`, **4 GB RAM minimum**, 8 GB+ recommended):

### Interactive Setup Wizard (Recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | bash
```

### University / Classroom Cyber Range (Non-Interactive)

Deploys the full platform, isolated Pro-CDP browser & `ProxyGate` (zero proxy internet egress), the isolated `172.30.66.0/24` cyber range (`web`, `ftp`, `ssh`, `redis`, `db`, `OWASP Juice Shop`), seeds a ready-to-use **Cyber Range** lab, opens `:8443`/`:8444`, and enables boot autostart:

```bash
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | \
  bash -s -- --profile university --seed-lab --autostart --open-firewall --non-interactive
```

### Small Company / Internal Security Team (Non-Interactive)

Deploys the clean production platform + Pro-CDP browser & `ProxyGate` with **zero demo vulnerable containers**, ready for authorized internal or scoped external targets:

```bash
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | \
  bash -s -- --profile team --domain autopwn.corp.local --autostart --open-firewall --non-interactive
```

The installer pulls pre-built multi-arch GHCR images (`ghcr.io/ashrafmostafanmap/autopwn-ai-{server,worker,browser}:latest`) and automatically falls back to a local Docker source build if GHCR is unreachable. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for custom PKI TLS certificates, offline/air-gapped campus bundles, hardware sizing (`4 GB` / `8 GB` / `10 GB elastic`), and day-2 `autopwn-server` commands.

---

## Key Capabilities

- **9-stage automated pipeline (works without any LLM):** authorization & resolved-IP scope check, discovery, port & service enumeration, vulnerability scanning (`nmap`, `nuclei`, `httpx`, `katana`, `ffuf`, `tlsx`, `subfinder`, `dnsx`, `gau`), normalization & deduplication, safe validation, risk scoring (`CVSS × criticality × exposure`), SHA-256 tamper-evident evidence, and Markdown/SARIF/MITRE ATT&CK/IOC reports.
- **Chat-first AI agent (`pydantic-ai-slim` v2):** `plan → execute → validate` modes enforced server-side, persistent `/skill` workflows, two-tier dynamic tool activation (`MAX_ACTIVE=18` + `activate_tools`), per-lab `autonomy_mode` (`supervised` | `cyber_range_auto`), inline `record_agent_finding`, and multi-provider LiteLLM failover (OpenAI, Anthropic, Gemini, OpenRouter, NVIDIA NIM, Groq, local Ollama/vLLM).
- **Isolated Pro-CDP browser & Burp-style `ProxyGate`:** 7 consolidated Pro-CDP tools (`browser_session`, `browser_act`, `browser_inspect_dom`, `browser_inspect_network`, `browser_inspect_storage`, `browser_inspect_sources`, `browser_eval_capture`) with live HTTP/WebSocket/SSE inspection, pause/modify/drop interception, and active replay. Every request passes through `mitmproxy` (`ProxyGate`) with resolved-IP `lab ∩ slice` enforcement and unconditional IMDS/loopback/link-local SSRF blocking. Optional `compose.proxy-egress.yaml` (`ADR G98`) enables scoped external web testing through `proxy` while keeping Chromium air-gapped on `agent_net`.
- **Bidirectional multimodal vision:** user-to-agent PNG/JPEG/WEBP uploads sanitized via `Pillow>=13` CDR (`agent_messages.attachments`) and agent-to-user masked live screenshots (`ArtifactImage` `<dialog>` lightbox, `Browser → Shots` filmstrip, and MCP `ImageContent`).
- **Granular RBAC, classroom governance & MCP:** 48 capability actions (including 8 `tools.*` toggles), per-user `user_permission_overrides`, bulk student CSV import, isolated target slices, student join-request queue, strict read-only `viewer`, owner-only historical read-only sessions for removed members (`G95`), tamper-evident PostgreSQL `audit_events` hash-chain, and PAT-authenticated `mcp.server.Server` (`:8444`).
- **Fast, accessible React 19 dashboard (`dashboard/`):** strict TypeScript (`0 any`), Vite 8 SPA, WCAG 2.2 AA light/dark theme (`Geist Variable`), ref-counted WebSocket events (`LabEventsProvider`), lazy DevTools inspector, and first-JS strictly `< 150 KB` gzip.

---

## Architecture & Stack

- **Backend:** Python 3.12+ (runtime `python:3.13-slim-bookworm`), FastAPI, SQLAlchemy 2.0, Alembic (30 tables), Celery, Redis 7.4.11, PostgreSQL 16.16, `mitmproxy` 12.x, Playwright 1.66.x remote + CDP, `pydantic-ai-slim` 2.x, `litellm`, `mcp` SDK 2.x, `Pillow>=13`.
- **Frontend:** React 19, TypeScript strict, Vite 8.4.6, React Router 7.18.8, `openapi-fetch`, `@fontsource-variable/geist` & `geist-mono`, Vitest, Playwright E2E, `eslint-plugin-jsx-a11y`.
- **Strict layer contracts:** enforced on every push via `.importlinter` (5/5 contracts).

---

## Development & Verification Gates

```bash
# Python gate: ruff (C901 <= 15), lint-imports (5/5), full pytest (RBAC, OpenAPI drift, deploy)
./tools/gate.sh
python tools/agent_eval.py --suite scripted

# Dashboard gate: tsc (app + e2e), eslint + jsx-a11y, vitest, vite build, bundle size (< 150 KB gz)
cd dashboard && npm run gate
```

---

## Documentation Map

| Document | Description |
|---|---|
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | One-command setup for universities & small teams, air-gapped bundles, TLS PKI, `autopwn-server` CLI |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Layered architecture, container isolation topology, 30-table schema & security invariants |
| [docs/architecture/](docs/architecture/00-overview.md) | Detailed architecture specifications (`00-overview.md`–`04-agent.md`) and ADRs (`G1`–`G98`) |
| [SECURITY.md](SECURITY.md) | Authorized-use policy, isolation boundaries, SSRF/CDR/vault/audit invariants, vulnerability reporting |
| [design/README.md](design/README.md) | Dashboard screens, WCAG 2.2 AA design tokens, modular stylesheet layout, logo assets |
| [TODO.md](TODO.md) | Open operational follow-ups and future backlog |
| [LICENSE](LICENSE) / [THIRD_PARTY.md](THIRD_PARTY.md) | MIT license and third-party open-source security tool attributions |
