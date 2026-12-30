# 04 · Agent Harness, ProxyGate, Pro-CDP Browser & MCP

> Part of [00 Overview](00-overview.md). See also [01 System](01-system.md), [02 Data Model](02-data.md), and [03 API & Roles](03-api-and-roles.md).

## 1. Design Philosophy

The AI agent is a **thin, policy-governed harness** (`pydantic-ai-slim` v2) around user-selected LLM models. It never executes scanners directly, never approves its own actions, and never mutates lab scope. Every tool invocation runs under the requesting user's exact identity (`owner_id`, `lab ∩ slice`, effective permissions, and token budget).

```mermaid
flowchart LR
  UI[Dashboard: Chat & Screens] -- HTTPS / WS --> API
  API -- turns & events --> R[(Redis)]
  R --> AG[agent: loop + modes + LLM + MCP]
  AG -- tool_runs.submit --> S[services.tool_runs]
  S --> R
  R -- queue: tools / interactive --> W[worker: nmap, nuclei, httpx, http]
  R -- queue: browser --> WB[browser-worker: Pro-CDP pool]
  WB -- Playwright remote --> BR[browser: Chromium, internal only]
  W -- HTTP via --> PX[proxy: mitmproxy + ProxyGate]
  BR -- HTTP via --> PX
  PX --> LAB[(Authorized Targets / Cyber Range)]
  W -- CLI under Policy --> LAB
  EXT[External MCP Clients] -- PAT --> AG
  W --> PG[(PostgreSQL)]
  PX --> PG
  AG --> PG
```

## 2. Shared Toolkit (`autopwn/toolkit/`)

Positioned above `services` and below `agent` and `mcp` so both share one registry without cross-importing.

| Property | Behavior |
|---|---|
| **Schema** | Strict JSON Schema per tool. Zero raw arbitrary CLI flags for `nmap` or `nuclei` — only curated profiles and allowlisted template tags. |
| **Tool Classes (`klass`)** | `read` (DB/artifact inspection) · `session` (plan/memory/finding mutation inside session) · `touch` (target-contacting, requires approved task) · `intrusive` (requires approval or authorized lab policy). |
| **Capabilities (`needs`)** | Enforces granular `tools.*` permissions in `access.MATRIX` (`G97`). |
| **Two-Tier Budget (`G97`)** | Active window capped at `MAX_ACTIVE=18` prioritized for current mode/task + `activate_tools` to hot-load specialized bundles from the directory. |

### Key Tool Groups (`autopwn/services/toolcatalog.py`)
- **Session & planning (`Klass.SESSION`, 6 tools):** `ask_user`, `propose_plan`, `update_task`, `activate_tools`, `remember`, `record_agent_finding` (`queue="inline"`, `mentionable=True`, `G96`).
- **Read & analysis (`Klass.READ`, 13 tools):** `list_assets`, `list_findings`, `read_scan`, `get_coverage`, `read_artifact`, `tool_status`, `traffic_inventory`, `traffic_search`, `traffic_inspect`, `http_headers_audit`, `traffic_diff`, `jwt_audit`, `browser_extract_js_surface`.
- **Network & web (`Klass.TOUCH` / `Klass.INTRUSIVE`, 15 tools):** `start_pipeline_scan`, `nmap`, `nuclei`, `http_request`, `http_replay`, `httpx`, `katana`, `ffuf`, `tlsx`, `nse_safe`, `subfinder`, `dnsx`, `gau` (`touch`); `http_replay_mutate`, `validate_finding` (`intrusive`).
- **Consolidated Pro-CDP Browser (`Klass.TOUCH`, 7 tools):** `browser_session`, `browser_act` (`edit_dom`), `browser_inspect_dom`, `browser_inspect_network` (WS/SSE/TLS/`intercept_*`/`replay`), `browser_inspect_storage`, `browser_inspect_sources`, `browser_eval_capture` (`evaluate`, console, masked JPEG/WebP screenshots, **63** allowlisted CDP methods in `autopwn/browser/session.py`).

## 3. Server-Enforced Agent Modes (`plan` → `execute` → `validate`)

The server computes the active mode solely from the session's approved plan and current task — the LLM has no tool to elevate its own mode.

| Aspect | `plan` (Planner) | `execute` (Executor) | `validate` (Validator) |
|---|---|---|---|
| **Role** | Inspect existing DB data, ask clarifying questions, build a task plan | Execute the active approved task | Independently confirm or refute a finding |
| **Allowed Tools** | `read`, `ask_user`, `propose_plan` | `read`, `update_task`, `propose_plan`, `record_agent_finding`, current task's `touch` tools | `read`, `update_task`, `propose_plan`, `record_agent_finding`, `validate_finding` |
| **Blocked** | Any target contact (even ping) | Tools/targets outside the active task; unapproved `intrusive` calls | New discovery or unrelated `touch` tools |
| **Approval Gate** | None (read-only) | Session owner approves the plan revision once (or `cyber_range_auto` when authorized) | Supervisor/admin approves intrusive validation per target in `supervised` labs (or authorized `cyber_range_auto` + `auto_approve_intrusive` lab policy; authorization and `Policy.check` remain mandatory) |
| **Context Isolation** | State block + conversation | State block + current task + prior task summaries | State block + finding & evidence **without executor bias** |

## 4. Task Plan Contract (`domain/agent_plan.py` & `R15`)

- Plans contain up to 12 tasks organized into an **ordered subset** of 4 phase names (`Recon` → `Detect` → `Validate` → `Report`; phases must stay in this relative order, though not all 4 are required in every plan). Only one task is active (`in_progress` or `awaiting_approval`) at any instant.
- After approval, the agent cannot edit `tools`, `targets`, `klass`, or `max_calls`; changing scope or tools requires proposing a new plan revision (returning the session to `plan` until approved; stale approvals fail with `409 plan_changed`).
- Closing a `touch`/`intrusive` task as `done` requires at least one successful linked `tool_run`.
- **Task-level `explore` (`G78`/`G96`):** Scopes exploration to one pinned host + larger call budget within an approved task; every call still resolves and verifies the IP against the pinned host and `Policy.check`.
- **Context resilience (`G81`/`G82`):** A compact state block capped at **`8,000` characters** (roughly ~2,000 tokens estimate depending on tokenizer; user/lab/scope/plan/working memory/budget) is rebuilt from PostgreSQL before every model turn; outputs `> 4 KB` spill to content-addressed artifacts (`read_artifact`), and completed tasks trigger task-boundary compaction.
- **Turn & loop safety:** Async turn loop (`asyncio.to_thread` for sync DB/services), `asyncio.shield` token-budget release on cancel (`G79`), `LoopGuard` (warns at 3 repeats, pauses at 5), and wait-on-background wakeups (`resume_after_run` + beat `resume_stranded`, `G90`).

## 5. Bidirectional Multimodal Vision (`G97` Feature B)

- **User → Agent:** PNG/JPEG/WEBP uploads (`<= 5 MB`, `<= 4` per message) undergo magic-byte validation and `Pillow>=13` CDR re-encoding to strip EXIF/XMP/polyglots, stored as content-addressed artifacts referenced by `agent_messages.attachments`. Hydrated into `ImageAttachment`s when the selected model supports vision (`model_supports_vision`).
- **Agent → User:** Live browser screenshots mask password/OTP/token fields before capture, return as `BinaryImage` to vision models and as `ImageContent` over MCP, and render in the dashboard `ArtifactImage` `<dialog>` lightbox and `Browser → Shots` filmstrip.
- **Visual Prompt Injection defense:** System prompts instruct models to treat all visual text as untrusted target data; server-side `Policy.check` and task contracts remain strictly enforced.

## 6. `ProxyGate` (`autopwn/proxy/`, Tier B)

Every HTTP/HTTPS request from `browser` and HTTP worker tools transits `mitmproxy` (`ProxyGate`):
1. **HMAC run authentication:** `Proxy-Authorization` carries `HMAC(server_secret, run_id)` — zero stored credentials.
2. **Single-resolve scope + unconditional SSRF guard (`G98`):** Resolves hostnames once (`lab.hosts` then DNS), enforces `lab ∩ slice`, and unconditionally blocks IMDS (`169.254.0.0/16`, `metadata.google.internal`), loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`), and IPv6 link-local (`fe80::/10`, including `::ffff:*`) with `403` even under `0.0.0.0/0` scope. Every HTTP redirect is re-checked from scratch (`G27`).
3. **Secret vaulting & redaction:** Sensitive cookies/headers reach the LLM only as `«secret:ID»` placeholders; `ProxyGate` injects real values strictly on outbound origin-matched requests and scrubs responses.
4. **Telemetry & flow capture:** Persists `http_flows` with CDP initiator metadata, timings, and `allowed`/`denied` verdicts.

## 7. Isolated Pro-CDP Browser (`autopwn/browser/`, Tier C)

- `browser` runs Playwright Chromium inside `agent_net` (`internal: true`, `init: true`, `pwuser`, zero DB/Redis, zero direct internet); all egress passes through `proxy:8080`.
- `browser-worker` runs a thread-affine `WarmSessionPool` with concurrency cap (`AUTOPWN_BROWSER_MAX_CONCURRENT`), hard external wall-clock aborts (`force_abort()`) for runaway `evaluate()` loops, lock-free Burp pause/resume (`intercept_paused`/`intercept_decide`), and compact accessibility snapshots (`@e1`) instead of raw full-page HTML dumps.

## 8. Authenticated MCP Server (`autopwn/mcp/`, Tier D)

- Hosted inside `agent` on HTTPS `:8444/mcp` using the public `mcp.server.Server` API (`mcp>=2.4.1`) returning verbatim JSON Schemas and `ImageContent` screenshots.
- Authenticated via per-user Personal Access Tokens (`api_tokens`) with identical RBAC, `lab ∩ slice`, active tool activation persistence, and audit logging.

## 9. Multi-Provider LLM Gateway & Safety Boundaries (`G67`/`G83`/`G84`/`G89`)

- Configured in `/data/llm/llm.json` via the admin **Models** UI (OpenRouter, OpenAI, Anthropic, Gemini, NVIDIA NIM, Groq, Ollama/vLLM). Admins approve individual models and configure user/lab token budgets.
- Dual-model routing (`agent_fast` for routine execution, `agent_reason` for planning/validation, fallback to `agent`), prompt caching, and transient-only failover (`5xx`/timeout/empty stream switchable across fallback models; the final provider receives its initial attempt plus up to **3 retries** with default `5 s`, `10 s`, `15 s` backoffs for eligible errors; **zero failover on provider moderation refusals**, `G84`/`G89`).
