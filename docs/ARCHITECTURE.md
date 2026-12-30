# AutoPwn-AI Architecture Overview

AutoPwn-AI combines an **automated 8-stage penetration-testing pipeline** (plus a separate reporting service, all functional without any LLM) with a **chat-first AI agent**, **isolated Pro-CDP browser & Burp-style `ProxyGate`**, **bidirectional multimodal vision**, and **granular RBAC** across a strict layered architecture.

---

## 1. Enforced Layer Architecture (`.importlinter` — 5/5 Contracts)

```text
launcher                                      (composition root: runs agent + MCP)
api | worker | agent | mcp | proxy | browser  (independent runtime sibling processes)
toolkit                                       (shared tool registry, envelope, LoopGuard, analyzers)
services                                      (auth, RBAC, Policy.check, plans, scans, findings, LLM gateway)
pipeline | db                                 (8-stage scan orchestrator | 30-table SQLAlchemy + Alembic)
adapters                                      (worker-only scanner wrappers: nmap, nuclei, httpx, katana, ffuf, tlsx...)
vulndb | llm                                  (offline NVD/KEV/EPSS SQLite | lazy LiteLLM + failover + discovery)
domain                                        (pure computation, zero internal autopwn imports; fingerprint loads bundled JSON data)
```

Key architectural invariants enforced by `.importlinter` in `./tools/gate.sh` and CI (on `main` pushes and pull requests):
- `autopwn.domain` forbids listed I/O libraries (`sqlalchemy`, `httpx`, `redis`, `celery`, `fastapi`, `litellm`, `socket`, `subprocess`) and internal `autopwn` imports (`domain/fingerprint.py` reads bundled static package data).
- `autopwn.api` forbids direct imports of `autopwn.db`, `sqlalchemy`, or `litellm` (`allow_indirect_imports = True`), never calls an LLM provider, and never returns or logs provider keys.
- Only `autopwn.worker` imports `autopwn.pipeline` and `autopwn.adapters`.
- `autopwn.settings` (`AUTOPWN_*` environment variables) is the single configuration source.

---

## 2. Container & Network Isolation Topology

| Container | Networks | Privileges & Responsibilities |
|---|---|---|
| `api` | `backend` (no outbound NAT) | FastAPI HTTPS `:8443`, SPA static hosting, Auth/RBAC, WebSocket + SSE events. Zero scanners, zero LLM. |
| `beat` | `backend` (no outbound NAT) | Periodic schedules, risk-acceptance & approval expiry, stranded run recovery. |
| `agent` | `egress` (`gw_priority: 100`) + `backend` | `pydantic-ai-slim` v2 turn loop, LiteLLM failover/vision, MCP Streamable HTTP `:8444`. Mounts `/data/llm:ro`. **Never** attached to `agent_net` or `lab`. |
| `worker` | `host` (`setpriv` → `uid/gid 10001`, ambient `NET_RAW`/`NET_ADMIN`, stripped bounding set) | Executes pipeline (`scans` queue) and CLI tools (`tools`/`interactive` queues). |
| `proxy` *(agent-web)* | `backend`, `agent_net` (+ `lab` if `--with-lab`; optional `egress` via `compose.proxy-egress.yaml`, ADR G98) | `mitmproxy` `ProxyGate` addon: HMAC run auth, single-resolve IP scope checks, unconditional IMDS/loopback/link-local SSRF blocking, origin-scoped secret vault injection, flow recording. |
| `browser` *(agent-web)* | `agent_net` (`internal: true`, `init: true`, `shm_size: 1gb`) | Isolated Playwright Chromium server (`pwuser`). Zero DB/Redis, zero direct internet; all HTTP routes through `proxy`. |
| `browser-worker` *(agent-web)* | `backend`, `agent_net` | Thread-affine `WarmSessionPool` consumer for the 7 consolidated Pro-CDP tools + Burp route interception. |
| `postgres` / `redis` | `backend` + `127.0.0.1` loopback | PostgreSQL 16.16 (30 tables, least-privilege per-service roles, immutable `audit_events` trigger) + Redis 7.4.11 (`requirepass`, `noeviction`). |

---

## 3. Data Model & Security Invariants

- **30-table PostgreSQL schema:** `0001_initial.py` (28 tables) + `0002_lab_requests.py` (`lab_requests`) + `0003_user_permission_overrides.py` (`user_permission_overrides`, `agent_messages.attachments`, non-owner `REVOKE` + `trg_audit_events_immutable` trigger).
- **Single policy gate (`services.policy.check`):** active user → RBAC/permissions → lab unlocked → recorded authorization → RoE techniques → time window → resolved-IP `lab ∩ slice` scope.
- **Granular RBAC (`access.MATRIX` + `permissions.effective_permissions`):** 48 actions including 8 `tools.*` capabilities, full superuser `admin` (`G93`), strict read-only `viewer`, and Q4 removed-member owner-only historical read-only access (`G95`).
- **Agent execution contract (`R15`, `G96`, `G97`):** `plan → execute → validate` modes enforced server-side; approved plan tasks pin tools, targets, and call budgets; two-tier `MAX_ACTIVE=18` + `activate_tools`; untrusted tool output framed with randomized nonces (`envelope`); sensitive headers/cookies vaulted as `«secret:...»` placeholders; Pillow CDR pixel re-encoding for user image uploads.

For the curated design decision index (`G1`–`G98`), see [docs/architecture/DECISIONS.md](architecture/DECISIONS.md).
