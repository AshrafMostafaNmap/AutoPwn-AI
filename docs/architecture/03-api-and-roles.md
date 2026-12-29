# 03 · API, Roles, RBAC & Dashboard Screens

> Part of [00 Overview](00-overview.md). Agent protocol details live in [04 Agent, Proxy & Browser](04-agent.md); design tokens and visual specs live in [design/README.md](../../design/README.md).

## 1. Platform Roles

All users sign in via the single unified `POST /api/auth/login` endpoint (`G5`/`G6`). Lab membership (`lab_access.access`) grants `owner | supervisor | viewer | student`; `admin` has global superuser access across all labs (`G93`).

| Role (`users.role`) | Who | Default Scope |
|---|---|---|
| **admin** | Platform administrator | Full superuser access across all labs, users, models, system health, and chat agent (`G93`). |
| **supervisor** | Instructor / team lead | Manages assigned labs, students, slices, approvals, findings, reports, and chat agent. |
| **viewer** | Auditor / stakeholder | Strictly **read-only** on assigned labs; zero mutations (`400` on mutating permission overrides); no chat agent. |
| **student** | Trainee / scoped operator | Scoped strictly to `lab ∩ slice` and granted capabilities; temporary password forced to rotate on first login. |

## 2. RBAC Capability Matrix

`●` all labs · `○` assigned labs · `◐` within `lab ∩ slice` & granted permissions (own results) · `👁` read-only · `—` denied

| Capability | admin | supervisor | viewer | student |
|---|:-:|:-:|:-:|:-:|
| Manage platform users (create, disable, role, permission overrides) | ● | — | — | — |
| Create student accounts & bulk CSV import in lab | ● | ○ | — | — |
| Reset staff password | ● | — | — | — |
| Reset student password (only if all student memberships belong to supervisor's labs) | ● | ○ | — | — |
| Create / delete labs | ● | — | — | — |
| Configure `scope`, `roe`, `authorization`, `window`, `hosts`, `exposure` | ● | — | — | — |
| Manage lab students, permissions & target slices | ● | ○ | — | — |
| Browse lab catalog & submit join request | — | — | — | ● |
| Approve / reject lab join requests (`lab_requests`) | ● | — | — | — |
| Edit asset criticality | ● | ○ | — | — |
| Launch / cancel pipeline scans | ● | ○ | — | ◐ (own) |
| Manage recurring scan schedules | ● | ○ | — | — |
| Approve / deny intrusive validators & tools | ● | ○ | — | — |
| View findings, assets & scans | ● | ○ | 👁 | ◐ |
| Download raw evidence | ● | ○ | 👁 | — (summary + own tool output) |
| Mark `false_positive` / `risk_accepted` / `signoff` | ● | ○ | — | — |
| Record remediation & trigger retest | ● | ○ | — | ◐ (own) |
| Generate & download reports / SARIF / ATT&CK / IOCs | ● | ○ | 👁 | ◐ (own) |
| Chat agent (`plan` / `execute` / `validate`) | ● (`G93`) | ○ | — | ◐ (`ai`) |
| Approve plan / skip task | own session | own session | — | own session |
| Personal Access Tokens (MCP `:8444`) | ● | ○ | — | ◐ (`ai`) |
| View & verify audit hash-chain | ● | ○ | 👁 | — |
| View / acknowledge alerts | ● | ○ | 👁 | — |
| System health & LLM Models/Keys/Budgets | ● | — | — | — |
| Change own password | ✔ | ✔ | ✔ | ✔ |

### Core Authorization Rules
- Unauthorized or foreign resources return **`404`** (never leaking existence).
- Granular per-user overrides (`user_permission_overrides`, `G93`) and 8 `tools.*` capabilities (`G97`) refine effective permissions via `services.permissions.effective_permissions()`; **`viewer` can never be granted any mutation**.
- **Removed lab members (`G95`):** Historical agent sessions and artifacts remain accessible to their original owner in strict **read-only** mode (`.ro-banner`), with zero ability to send messages or run tools.

## 3. Chat-First Dashboard Architecture

```text
┌──────────────┬──────────────────────────────────────┬───────────────────┐
│ AutoPwn      │ Session title [ target ]             │ Tasks  HTTP  Ctx  │
│ + New session│ ▪ Check known CVEs          3 of 5   │ ───────────────── │
│ Overview     ├──────────────────────────────────────┤ Recon             │
│ Findings     │                                      │ ✓ Find services   │
│ Scans        │        CHAT (centered, 720px)        │ Detect            │
│ Approvals    │  messages + step cards + plan card   │ ✓ Exact versions  │
│ More …       │                                      │ ▪ Check CVEs      │
│ ──────────── │                                      │    nuclei, 12 s   │
│ Today        │  ┌────────────────────────────────┐  │ Validate          │
│  Session …   │  │ Reply to the agent             │  │ ▫ Confirm match   │
│ Yesterday    │  │ + ▪▪▫ Execute    model  ◔  ↑  │  │ Report            │
│ user · lab   │  └────────────────────────────────┘  │ ▫ Write summary   │
└──────────────┴──────────────────────────────────────┴───────────────────┘
```

- **Default landing route:** `/chat` for users with `ai` permission; first permitted route (`/overview`, `/findings`, etc., fallback `/profile`) when `ai` is disabled.
- **Right inspector drawer:** **Tasks** (phases + current task + tool runs), **HTTP** (ProxyGate recorded flows), **Browser** (lazy Pro-CDP DevTools + masked Shots filmstrip + `<dialog>` lightbox), and **Context** (scope, slice, permissions, token budget).
- **Accessible by construction (`design/README.md`):** Light & dark themes verified against WCAG 2.2 AA (`>= 4.5:1` text, `>= 3.0:1` UI controls), `44px` mobile touch targets, reduced-motion support, and first-JS bundle `< 150 KB` gzip.

## 4. REST, WebSocket & MCP API Surface (`/api`)

All endpoints return JSON, use structured errors `{ "code", "message" }`, paginate with keyset cursors (`?limit=50&after=<cursor>` → `{ items, next }`), and emit OpenAPI schemas synced into `dashboard/openapi.json` and `dashboard/src/shared/api/schema.d.ts`.

| Group | Endpoints |
|---|---|
| **auth** | `POST /auth/login` · `POST /auth/refresh` · `POST /auth/logout` |
| **me** | `GET/PATCH /me` · `POST /me/password` · `GET /me/permissions?lab_id=` · `GET/DELETE /me/sessions[/{id}]` · `GET/POST/DELETE /me/tokens[/{id}]` |
| **users** | `GET/POST /users` · `POST /users/import` · `GET/PATCH /users/{u}` · `GET /users/{u}/permissions?lab_id=` · `PUT/DELETE /users/{u}/permissions/{action}` · `POST /users/{u}/reset-password` · `POST /users/{u}/active` · `POST /users/{u}/role` |
| **labs** | `GET/POST /labs` · `GET/PATCH/DELETE /labs/{id}` · `PUT/DELETE /labs/{id}/authorization` · `PUT /labs/{id}/hosts` · `POST /labs/{id}/unlock` · `GET/PUT /labs/{id}/budget` |
| **members** | `GET/POST /labs/{id}/members` · `DELETE /labs/{id}/members/{u}` · `PUT .../permissions` · `PUT .../slice` |
| **requests** | `GET /catalog` · `POST /catalog/{id}/request` · `GET /requests` · `POST /requests/{id}/{u}/approve` · `POST /requests/{id}/{u}/reject` |
| **assets** | `GET /labs/{id}/assets` · `PATCH /assets/{id}` |
| **scans** | `GET /labs/{id}/scans` · `POST /scans` · `GET /scans/{id}` · `GET /scans/{id}/stages` · `POST /scans/{id}/cancel` |
| **schedules** | `GET/POST /labs/{id}/schedules` · `PATCH/DELETE /schedules/{id}` |
| **findings** | `GET /labs/{id}/findings` · `GET /findings/{id}` · `GET /findings/{id}/evidence/{sha256}` · `POST /findings/{id}/status` · `POST /findings/{id}/remediation` · `POST /findings/{id}/retest` · `POST /findings/{id}/signoff` |
| **approvals** | `GET /labs/{id}/approvals` · `GET /labs/{id}/approvals/mine` · `POST /approvals/{id}/decide` · `POST /findings/{id}/validate` |
| **reports** | `GET/POST /labs/{id}/reports` · `GET /reports/{id}/download` · purple exports (`iocs`, `attack-layer`, `sarif`) |
| **audit & alerts** | `GET /audit` · `GET /labs/{id}/audit` · `GET /audit/verify` · `GET /audit/export` · `GET /alerts` · `POST /alerts/{id}/ack` |
| **agent** | `GET/POST /agent/sessions` (`?historical=true`) · `GET/PATCH/DELETE /agent/sessions/{id}` · `POST .../archive` · `POST .../messages` · `POST .../attachments` · `GET .../artifacts/{sha}` (`?download=1`) · `GET .../artifacts/{sha}/json` · `GET .../plan` · `POST .../plan/approve` · `POST .../plan/reopen` · `POST .../tasks/{tid}/skip` · `POST .../resume` · `POST .../cancel` · `GET .../tool-runs` · `GET /tool-runs/{id}` · `GET .../flows` · `GET /flows/{id}` |
| **ai & system** | `POST /findings/{id}/explain` · `POST /scans/{id}/summary` · `GET /health` · `GET /stats` |
| **llm** | `GET /llm/config` · `GET /llm/catalog` · `POST /llm/catalog/refresh` · `PUT/DELETE /llm/models/{id}` · `PUT/DELETE /llm/keys/{NAME}` · `PUT /llm/defaults` · `POST/GET /llm/test[/{id}]` · `GET /llm/usage` · `GET /llm/available` |
| **events & MCP** | `WS /events?lab_id=` (ref-counted per lab via `LabEventsProvider`) · `https://<host>:8444/mcp` (PAT-authenticated `mcp.server.Server`) |

## 5. API Security Controls

- Single-resolve hostname pinning (`R1`) and student `lab ∩ slice` intersection (`Policy.check`).
- Per-IP login rate limiting, per-username lockout, strict request body size limits, same-origin CORS, and stack-trace-free structured error responses.
- WebSockets terminate cleanly on logout/session revocation; `viewer` cannot revoke other users' sessions.
- Complete tenant isolation across `agent_sessions`, `tool_runs`, `http_flows`, `api_tokens`, and `reports`, verified automatically by `tests/api/test_rbac.py`.
