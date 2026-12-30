# 01 · System Architecture: Layers, Containers & Rules

> Part of [00 Overview](00-overview.md). See also [02 Data Model](02-data.md), [03 API & Roles](03-api-and-roles.md), and [04 Agent, Proxy & Browser](04-agent.md).

## 1. Enforced Layer Architecture (`.importlinter`)

```text
autopwn/
  domain/      Finding, Asset, Scope, RoE, Rate, risk, fingerprint, finding_state, agent_plan, redaction, vault
  vulndb/      Offline CVE / CISA KEV / EPSS matching                                          ← domain
  llm/         LLMProvider protocol, lazy LiteLLM adapter, failover, catalog, llm.json         ← domain
  adapters/    Subprocess runner, nmap, nse, nuclei, openvas (optional), passive, http         ← domain, vulndb
  pipeline/    Stage protocol, orchestrator, 8 stages, validators, StageSink protocol          ← domain, adapters
  db/          SQLAlchemy tables, Alembic 0001/0002/0003+, repositories, Database, DbSink      ← domain
  services/    accounts, auth, access, permissions, labs, policy, scans, findings, approvals,
               evidence, audit, schedules, reports, purple, assets, ai, agent_sessions,
               agent_plans, tool_runs, toolcatalog, flows, tokens, llm_gateway, llm_admin      ← domain, db, llm
  toolkit/     Shared tool registry, schemas, envelope framing, LoopGuard, analyzers           ← services
  launcher/    Composition root starting agent + MCP in one container                          ← above siblings
  api/ | worker/ | agent/ | mcp/ | proxy/ | browser/   Independent runtime processes           ← services (+ toolkit)
  settings.py  Single environment-backed configuration source (AUTOPWN_*)
  cli.py       Server administration commands (init, migrate, serve, worker, agent, seed-range, ...)
```

**Import-linter enforces 5 dependency contracts (checked in `./tools/gate.sh` and CI on `main` pushes and pull requests):**

1. **Layers:** `launcher` → `api | worker | agent | mcp | proxy | browser` → `toolkit` → `services` → `pipeline | db` → `adapters` → `vulndb | llm` → `domain`.
2. **Worker-only target execution:** Only `autopwn.worker` may import `autopwn.pipeline` or `autopwn.adapters`.
3. **Pure domain imports:** `autopwn.domain` forbids internal `autopwn` imports and external I/O libraries (`sqlalchemy`, `httpx`, `redis`, `celery`, `fastapi`, `litellm`, `socket`, `subprocess`); note that `autopwn/domain/fingerprint.py` reads its static bundled correlation JSON from package data.
4. **API direct-import isolation:** `autopwn.api` forbids direct imports of `autopwn.db`, `sqlalchemy`, or `litellm` (`allow_indirect_imports = True` so services can sit underneath), never calls an LLM provider, and never returns or logs provider keys.
5. **Settings purity:** `autopwn.settings` depends on no internal modules (`domain`, `db`, `services`).

## 2. Container & Network Topology (`deploy/server/compose.yaml`)

| Service | Networks | Responsibility |
|---|---|---|
| `api` | `backend` (no outbound NAT), HTTPS `:8443` | Auth, RBAC, `Policy.check`, REST/WS/SSE, static SPA hosting. Zero scanners, zero LLM. |
| `worker` | `host` + ambient `NET_RAW`/`NET_ADMIN` via `setpriv` (`uid/gid 10001`) | Pipeline (`scans` queue) and CLI tools (`tools`, `interactive` queues). Runs `nmap`, `nuclei`, `httpx`, `katana`, `ffuf`, `tlsx`, `subfinder`, `dnsx`, `gau`. |
| `beat` | `backend` | Once-per-minute loop: due schedules, expiring risk acceptances & approvals, stranded run recovery. |
| `agent` | `egress` (`gw_priority: 100`) + `backend` | `pydantic-ai-slim` v2 agent loop, LiteLLM calls, authenticated MCP server (`:8444`). Mounts `/data/llm:ro`. Never attached to `agent_net` or `lab`. |
| `proxy` *(agent-web)* | `backend`, `agent_net` (+ `lab` if `--with-lab`; optional `egress` via `compose.proxy-egress.yaml`, ADR G98) | `mitmproxy` `ProxyGate` addon: HMAC run auth, resolved-IP scope & SSRF guard, secret vault injection, flow capture. |
| `browser` *(agent-web)* | `agent_net` (`internal: true`, `init: true`, `shm_size: 1gb`) | Isolated Playwright Chromium server (`pwuser`). Zero DB/Redis, zero direct internet; proxy-only egress. |
| `browser-worker` *(agent-web)* | `backend`, `agent_net` | Queue consumer (`browser`) driving `WarmSessionPool` Pro-CDP sessions. |
| `postgres` · `redis` | `backend` + `127.0.0.1` loopback (for `worker`) | PostgreSQL 16.16 (least-privilege per-service roles + immutable `audit_events` trigger) and Redis 7.4.11 (`requirepass`, `noeviction`). |
| `lab` *(optional)* | `lab` (`internal: true`, `172.30.66.0/24`) | Isolated cyber range (`web`, `ftp`, `ssh`, `lab-redis`, `db`, `juice-shop`) via `compose.lab.yaml`. |

### Compose Network Attachments & Application-Policy Boundaries

The table below separates **Docker Compose network attachment** from **application-layer enforcement** (`Policy.check` / `ProxyGate`). Shared networks alone do not replace host firewalls or runtime verification (`autopwn-server doctor --isolation`):

| Container | Compose Networks | Postgres / Redis | Cyber Range (`lab`) | `proxy` | Outbound Internet |
|---|---|---|---|---|---|
| `api` | `backend` (no masquerade) | Attached (`backend`) | Not attached | Not configured (`backend` shared only when `agent-web` enabled) | No Compose NAT route |
| `agent` (+mcp) | `egress` (`gw_priority: 100`), `backend` | Attached (`backend`) | Not attached | Not configured | Attached (`egress` — app calls configured LLM providers; restrict egress at host firewall if provider-only allowlisting is required) |
| `worker` | `host` | Loopback (`127.0.0.1`) | Host routing | Loopback (`127.0.0.1:8080`) | Uses host network stack — target destinations are enforced by `Policy.check` / `ProxyGate` and host firewall, not Compose isolation |
| `beat` | `backend` (no masquerade) | Attached (`backend`) | Not attached | Not configured | No Compose NAT route |
| `proxy` *(agent-web)* | `backend`, `agent_net` (+ `lab` with `--with-lab`; + `egress` only with `compose.proxy-egress.yaml`) | Postgres on `backend`; Redis unused | Attached with `--with-lab` | — | No NAT route by default; attached to `egress` only with `compose.proxy-egress.yaml` (`ADR G98`, governed by `ProxyGate` scope + SSRF guard) |
| `browser` *(agent-web)* | `agent_net` (`internal: true`) | Not attached (no route) | Not attached (proxy only) | Attached (`agent_net`) | Not attached (proxy only) |
| `browser-worker` *(agent-web)* | `backend`, `agent_net` | Attached (`backend`, DB + Redis config) | Not attached | Attached (`agent_net`) | No Compose NAT route |

> **ADR G98 (Scoped Proxy-Only Egress, SSRF Guard, and 8 GB Defaults):** By default, `proxy` has no internet route (`backend` disables IP masquerade and `agent_net` is `internal: true`). When the optional `deploy/server/compose.proxy-egress.yaml` overlay is enabled (`--with-proxy-egress`, `autopwn-server proxy-egress on`, `.proxy-egress-on`, or `AUTOPWN_PROXY_EGRESS=1`), **only `proxy`** attaches to `egress` (`gw_priority: 100`); `api`, `beat`, `browser`, and `browser-worker` remain completely isolated. `ProxyGate` (`autopwn/proxy/gate.py`) enforces resolved-IP scope checks plus an unconditional deny guard for `169.254.0.0/16`, `127.0.0.0/8`, `::1/128`, `0.0.0.0/8`, `::/128`, `fe80::/10` (`::ffff:*` unwrapped via `domain.scope.network`), and `metadata.google.internal` / `metadata.goog`, returning HTTP `403` (`verdict="denied"`) even when `in_scope` includes `0.0.0.0/0` or `::/0`. RFC1918 lab ranges remain governed strictly by `lab.scope`. Default container memory ceilings target an 8 GB host (`postgres: 512m`, `redis: 256m` / `--maxmemory 128mb`, `api: 512m`, `beat: 256m`, `agent: 1280m`, `worker: 768m` with `HOME=/data` and `XDG_CONFIG_HOME=/data/.config`, `proxy: 512m`, `browser: 2048m` with `init: true` and `shm_size: 1gb`, `browser-worker: 512m`); `install.sh` applies 4 GB baseline overrides when host RAM is below 5.5 GB and auto-enables `compose.elastic-10gb.yaml` at 9.5 GB+.

### Secrets, LLM Keys & Lifecycle

- **LLM provider keys (`G67`):** Written atomically by `api` into `/data/llm/llm.json` (mode `0600`). `api` never returns, logs, or audits raw keys and never imports `litellm`. `agent` mounts `/data/llm:ro` (directory mount so atomic renames remain visible) and is the only container contacting LLM providers.
- **Deployment & operations (`G94`):** One-command root `install.sh` bootstraps `deploy/server/install.sh` with `--profile university|team`, pre-built multi-arch GHCR images (auto-fallback to local build), TLS provisioning, and `autopwn-server` (`status`, `doctor --isolation`, `backup --encrypt`, `upgrade`, `lab`, `proxy-egress`, `elastic`, `uninstall`). `cmd_backup` is retained and hardened (`G94`).

## 3. Pipeline Flow & Mandatory Design Rules (`R1`–`R15`)

```mermaid
sequenceDiagram
  participant UI
  participant API
  participant S as services.scans
  participant Q as Redis
  participant W as worker
  participant P as pipeline
  participant DB
  UI->>API: POST /api/scans {lab_id, targets, techniques, rate_profile}
  API->>S: request(actor, ...)
  S->>S: Policy.check: active -> RBAC -> lab -> auth -> RoE -> window -> scope
  S->>S: Resolve hostnames once -> targets_resolved
  S->>DB: scan(queued) + audit
  S->>Q: autopwn.scan(scan_id) on queue 'scans'
  API-->>UI: 202 Scan {id, status, ...}
  Q->>W: autopwn.scan
  W->>DB: exit early if completed/cancelled (R2)
  W->>P: run(scan, sink)
  loop Stages 1..8
    P->>DB: stage_run + stage_outputs immediately
    P-->>UI: event via Redis pub/sub + WebSocket
  end
  P->>DB: intrusive validator? scan=awaiting_approval (frees worker)
  UI->>API: POST /api/approvals/{id}/decide
  API->>Q: autopwn.scan (resume)
```

| Rule | Invariant |
|---|---|
| **R1** | **Single hostname resolution:** Resolve once at request time (`lab.hosts` first, then DNS) and pin `targets_resolved`. All scope and exclusion checks run on resolved IPs, defeating DNS rebinding. |
| **R2** | **Idempotent worker execution:** Workers inspect scan state first; `completed`/`cancelled` exits immediately, otherwise resumes from the first incomplete stage. |
| **R3** | **Non-blocking approvals:** Intrusive validators transition the scan to `awaiting_approval` and release the worker; approval decision re-enqueues resumption. |
| **R4** | **True cancellation:** Scanners run in dedicated process groups; cancellation delivers `SIGTERM` followed by `SIGKILL` after 5 s. |
| **R5** | **Argument injection defense:** Targets starting with `-` are rejected; CLI invocations pass `--` before target arguments. |
| **R6** | **Target policy gate:** Target-touching pipeline scans and agent tools pass `Policy.check` first, and calling services record the targets and decision in `audit_events`. |
| **R7** | **Crash-resilient stages:** Each stage persists outputs immediately; a later failure preserves earlier stage data. |
| **R8** | **Bounded rate & timeout:** Every scanner enforces an explicit timeout and rate profile (`quiet`, `balanced`, `aggressive`). |
| **R9** | **Pluggable adapters:** Adding a scanner adapter is a single file + registration without editing pipeline stages. |
| **R10** | **Strict verification semantics:** `detected` is distinct from `validated`. |
| **R11** | **Provenance on every finding:** Every finding links to scanner observations, rule ID, raw SHA-256 hash, and evidence. |
| **R12** | **Authorization before network:** Labs require an active authorization record before any scan; out-of-scope requests fail before any socket opens. |
| **R13** | **Per-student concurrency caps:** 1 running + 1 queued scan, and at most 2 concurrent agent tool runs (`429 limit`). |
| **R14** | **Safe vs. intrusive validation:** Safe validators run automatically; `intrusive` validators pause for supervisor/admin approval in `supervised` labs (or follow the authorized `cyber_range_auto` + `auto_approve_intrusive` lab policy when explicitly enabled). |
| **R15** | **Agent task contract:** Target-touching agent tools must match the current task in an approved plan (`tools`, resolved `targets`, `max_calls`) before `Policy.check`. `explore` remains task-level only (`G96`). Per-lab `autonomy_mode` (`supervised\|cyber_range_auto`) and `auto_approve_intrusive` (`G97`) never bypass `Policy.check` or scope. |

## 4. Single Policy Gate (`services.policy.check`)

Evaluated strictly in order — the first failure returns `Decision(allowed=False, reason=...)` (and calling services such as `scans.request` and `tool_runs.submit` record the decision in `audit_events`):

`active user → RBAC/permissions (incl. non-empty student effective slice) → lab unlocked → authorization present → RoE technique allowed → time window → resolved-IP scope (lab ∩ slice)`

HTTP status semantics are distinct:
- **`401`:** missing, invalid, or expired authentication credentials.
- **`403`:** authenticated user whose role, overrides, lab permissions, or empty target slice (`no_slice_assigned`) forbids the action, or a policy refusal on an authorized lab.
- **`404`:** unknown resource, foreign lab, or another student's owned resource (prevents existence leakage).

## 5. Performance & Resource Budgets

| Metric | Target |
|---|---|
| List endpoints (p95 on 10k findings) | `< 200 ms` (composite indexes + keyset cursor pagination) |
| Login (p95) | `< 600 ms` (fixed Argon2id parameters) |
| Supervisor API latency during 30 concurrent chats | `< 1 s` (LLM isolated in `agent` container) |
| Dashboard first-load JS bundle | `< 150 KB` gzip (`npm run size`) |
| Worker restart mid-scan | Resumes cleanly without data loss (`R2`) |
