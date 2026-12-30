# Architectural Decision Records (`G1`–`G98`)

> Curated summary of active and superseded architectural decisions implemented across [00 Overview](00-overview.md), [01 System](01-system.md), [02 Data Model](02-data.md), [03 API & Roles](03-api-and-roles.md), and [04 Agent, Proxy & Browser](04-agent.md). Historical numbering is preserved (retired/unassigned numbers such as `G15`, `G22`, `G30`–`G31`, `G51`, `G68`–`G69` are intentionally not reused), and superseding IDs are noted explicitly.

## Core Platform & Governance (`G1`–`G43`)

| ID | Status | Decision |
|---|---|---|
| **G1** | Accepted | Display raw **CVSS** (driving severity `band`) alongside computed **`risk_score = CVSS × criticality × exposure`** (weights `<= 1.0`, unset = `1.0`) for in-lab prioritization. |
| **G2** | Accepted | English-only UI, code, comments, docs, and commit messages. |
| **G3** | Accepted | Generate strict TypeScript API types directly from FastAPI OpenAPI (`openapi-typescript`, `test_openapi_drift.py`, and `npm run schema:check`). |
| **G4** | Accepted | Keep brand logos in `design/logo/` and keep private planning notes git-ignored. |
| **G5 / G6** | Accepted | Unified `POST /api/auth/login` with username + password for all roles; legacy PIN authentication removed; temporary student passwords force rotation (`must_change`). |
| **G7** | Accepted | JWT access token 10 min; refresh session 12 h; idle timeout 15 min. |
| **G8 / G10** | Accepted | Only `admin` creates/deletes labs and edits `scope`, `roe`, `authorization`, `window`, and `hosts`. Supervisors manage students, slices, and permissions within assigned labs. |
| **G9 / G11** | Accepted | Students may belong to multiple labs; supervisors can create student accounts and bulk-import CSV rosters inside their labs. |
| **G12 / G13** | Accepted | Accept IP, CIDR, hostname, and URL targets (single resolution `R1`); scans configure targets, techniques, and rate profile (`quiet`/`balanced`/`aggressive`). |
| **G14 / G24** | Accepted | Structured scan schedules (`hours`/`daily`/`weekly`) with at most one pending scan (`pending_scan_id`) per schedule (supersedes `G15`). |
| **G16 / G17** | Accepted | Safe validators run automatically in stage 6; `intrusive` validators pause for approval. Retest runs a full host scan. |
| **G18** | Accepted | Mandatory `reason` on `false_positive` and `risk_accepted`; `risk_accepted` requires `accepted_until` and automatically reverts to `detected` on expiry via `beat`. |
| **G19 / G20 / G25** | Accepted | Students see structured evidence summaries; staff access raw payloads. Reports are integrity-hashed Markdown (`executive`/`technical`) scoped per owner for students. |
| **G21 / G40** | Accepted | In-app alerts for new/regressed High/Critical findings, failed/partial/skipped scans, and pending approvals; audit integrity verified on demand in the Audit screen. |
| **G23** | Accepted | Append-only SHA-256 hash-chained `audit_events` retained permanently. |
| **G26 / G27** | Accepted | Resolve hostnames against per-lab `hosts` first, then host DNS. Follow HTTP redirects only while each resolved destination passes `Policy.check` / `ProxyGate`. |
| **G28** | Superseded by **G94** | Original plan to drop backup CLI — reversed by `G94` to keep and harden `cmd_backup`. |
| **G29** | Accepted | Automated Vitest unit/component tests + Playwright E2E specs for core user journeys. |
| **G32–G39** | Accepted | Fixed sidebar + lab switcher; Overview (bands, risk trend, needs-decision); server-paginated Findings; stage-timeline Scan detail; slice-filtered Assets; concise Members table; admin System health view. |
| **G41–G43** | Accepted | Per-student concurrency caps (1 running + 1 queued scan, 2 concurrent agent runs); >= 12-char password policy; no 2FA required. |

## AI Agent, Proxy, Browser & MCP Architecture (`G44`–`G87`)

| ID | Status | Decision |
|---|---|---|
| **G44 / G45** | Accepted | Remove standalone threat-intel module to focus on the 8-stage scan pipeline (plus separate reporting service) and agent; provide one-command `install.sh` + `autopwn-server` CLI. |
| **G46** | Superseded by **G71** | Light theme is default; dark theme available via toggle. |
| **G47–G50** | Accepted | Real policy-governed chat-first pentest agent in an isolated `agent` container; curated worker tools (zero raw shell); authenticated MCP server reusing the shared `toolkit`. |
| **G52–G66** | Accepted | Chat-first workspace with `plan`/`execute`/`validate` modes, right-hand Tasks/HTTP/Browser/Context inspector, `mitmproxy` (`ProxyGate`, Tier B), isolated Playwright Chromium (Tier C), per-user token budgets, and per-user isolation. |
| **G67 / G70** | Accepted | Multi-provider LLM registry stored in `/data/llm/llm.json` (mode `0600`), written by `api` (keys masked, never logged), read-only mounted by `agent`; admin-approved model catalog and flexible per-user/per-lab token budgets. |
| **G71** | Accepted | Approved WCAG 2.2 AA design system (light default + dark theme, Geist / Geist Mono, modular CSS tokens in `dashboard/src/styles/tokens.css`). |
| **G72–G75** | Accepted | Three server-enforced modes (`plan` strictly read-only, `execute` bound to current approved task, `validate` isolated from executor bias); locked JSON task plan contract (`R15`). |
| **G76 / G80** | Accepted | Single autonomous agent loop (no multi-agent swarm or RAG) supported by one-shot context-isolated analysis helpers (`agent_fast`) that return compact JSON leads with zero target access. |
| **G77 / G81** | Accepted | Store task plan (`agent_sessions.plan`) and structured working memory (`agent_sessions.memory`) as JSON columns updated under session row lock. |
| **G78** | Accepted | Scoped `explore` tasks pin a single host with an expanded read/web call budget; every call verifies resolved IP against the pinned host and `ProxyGate`. |
| **G79** | Accepted | Async `agent` runtime (`acomplete`) wrapping sync DB/services via `asyncio.to_thread`, with `asyncio.shield` releasing reserved token budgets on turn cancellation. |
| **G82** | Accepted | Tool outputs `> 4 KB` spill to content-addressed artifacts (`read_artifact`); task-boundary compaction summarizes finished tasks; browser uses accessibility snapshots (`@e1`) and records CDP initiators in `http_flows.meta`. |
| **G83** | Accepted | Dual-model routing (`agent_fast` for execution, `agent_reason` for planning/validation), prompt caching (`cache_control`), reasoning token ceilings, and JSON retry guards. |
| **G84** | Rejected | Explicitly rejected unmoderated provider routing and failover on provider moderation refusals; authorized context is supplied transparently in the state block instead. |
| **G85** | Accepted | Reproducible `tools/agent_eval.py` benchmark (`ScriptedProvider` in CI; opt-in live cyber-range evaluation against `deploy/lab/ground_truth.json`). |
| **G86** | Evolved by **G97** | Mode-scoped active tool budget (expanded from 14 to two-tier `MAX_ACTIVE=18` + `activate_tools` in `G97`). |
| **G87** | Accepted | Tier B (`proxy`) and Tier C (`browser`) are core load-bearing capabilities for web/IDOR/auth testing. |

## Stabilization, Granular RBAC, Multimodal Vision & Hardening (`G88`–`G98`)

| ID | Status | Decision |
|---|---|---|
| **G88** | Superseded by **G93** | Previously disabled chat for `admin` — superseded by `G93` restoring full `admin` superuser access. |
| **G89** | Accepted | Strict failover classification: switch only on transport/5xx/timeout/empty-stream errors (final provider receives its initial attempt plus up to 3 retries with default `5 s`, `10 s`, `15 s` backoffs for eligible errors); never fail over on refusals or invalid-request errors. |
| **G90** | Accepted | Event-driven waiting (`waiting_on`) + worker wakeup (`resume_after_run`) + `beat` backstop (`resume_stranded`) instead of polling `tool_status`. |
| **G91** | Accepted | Adaptive light/dark brand `favicon.svg` wired into `dashboard/index.html`. |
| **G92** | Accepted | Student lab discovery (`GET /api/catalog`) and join requests (`lab_requests`, forward migration `0002_lab_requests.py`, 29 tables); pending requests grant zero lab visibility (`404`). |
| **G93** | Accepted | **Supersedes `G88`:** `admin` has full superuser access including chat/agent (`●`); `viewer` remains strictly read-only across all mutations. Forward migration `0003_user_permission_overrides.py` adds table #30 (`user_permission_overrides`) and database-level `audit_events` immutability (`REVOKE` + `BEFORE UPDATE OR DELETE` trigger). `0001_initial.py` and `0002_lab_requests.py` remain immutable. |
| **G94** | Accepted | **Supersedes `G28`:** Retain and harden `cmd_backup` in `deploy/server/autopwn-server` (dynamic project volume detection, `gzip -t`/`tar -tzf` verification, optional AES-256-CBC `--encrypt`, `--keep N` retention, `SHA256SUMS`, mode `0600`). |
| **G95** | Accepted | Removed lab members retain owner-only **read-only** access to their historical agent sessions and artifacts (`?historical=true`), with zero ability to submit messages or run tools. |
| **G96** | Accepted | `record_agent_finding` is `Klass.SESSION`, `queue="inline"`, `mentionable=True`; `explore` remains strictly task-level (never session-wide). |
| **G97** | Accepted | **Features A+ / B / C & v2 runtime stack:** (1) `tools.*` capabilities in `access.MATRIX`, per-lab `autonomy_mode` (`supervised\|cyber_range_auto`) + `auto_approve_intrusive` under `Policy.check`, two-tier `MAX_ACTIVE=18` + `activate_tools`; (2) 7 consolidated Pro-CDP tools + Burp-style `browser_intercept`; (3) bidirectional multimodal vision via `agent_messages.attachments` + Pillow CDR + masked screenshots; (4) `pydantic-ai-slim` v2 harness and public `mcp.server.Server` (`ImageContent` + verbatim schemas). |
| **G98** | Accepted | **Scoped proxy-only egress overlay, SSRF guard & 8 GB defaults:** Optional `deploy/server/compose.proxy-egress.yaml` overlay (`--with-proxy-egress`, `autopwn-server proxy-egress on`, `.proxy-egress-on`, `AUTOPWN_PROXY_EGRESS=1`) attaches **only `proxy`** to `egress` (`gw_priority: 100`) via mapping syntax so `lab` merges cleanly; `api`, `beat`, `browser`, and `browser-worker` stay isolated with zero outbound NAT. `ProxyGate` unconditionally blocks `169.254.0.0/16`, `127.0.0.0/8`, `::1/128`, `0.0.0.0/8`, `::/128`, `fe80::/10` (`::ffff:*` unwrapped via `domain.scope.network`), and `metadata.google.internal`/`metadata.goog` with HTTP `403` (`verdict="denied"`) even under `0.0.0.0/0` scope. Sets `browser` `init: true`, `worker` `HOME=/data` + `XDG_CONFIG_HOME=/data/.config`, and 8 GB default container caps (4 GB automatic fallback `< 5.5 GB` RAM; `compose.elastic-10gb.yaml` at `>= 9.5 GB` RAM). |

## Research Foundations (`G72`–`G82`)

- **PentestGPT v2 & VulnBot:** Long-horizon failures stem primarily from context/state drift rather than raw model weakness → persistent DB-backed state block, structured working memory (`G81`), and task-boundary compaction (`G82`).
- **PentestEval & Anthropic Long-Running Harnesses:** Explicit phase-ordered JSON task contracts with single-task focus and separate validation context prevent skipped verification and confirmation bias (`G72`–`G75`).
- **Secure Plan-Then-Execute & Prompt-Injection Defense Patterns:** Binding tools/targets to an approved plan blocks untrusted content from introducing new tools or out-of-scope hosts, complemented by `ProxyGate`, `envelope` framing, and `vault` redaction.
