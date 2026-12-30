# 02 · Data Model (30-Table PostgreSQL Schema)

> Part of [00 Overview](00-overview.md). **Migrations `0001_initial.py` (28 tables) and `0002_lab_requests.py` (29 tables, `G92`) are immutable.** Schema changes occur exclusively via ADR-approved forward migrations (`0003_*`+). Forward migration `0003_user_permission_overrides.py` adds table #30 (`user_permission_overrides`, `G93`), `agent_messages.attachments` (`G97`), and database-level `audit_events` immutability triggers (`G93`).

## 1. Core Data Decisions (`M1`–`M12`)

| ID | Decision |
|---|---|
| **M1** | **Unified `findings` table:** Pipeline and agent findings share one table (`source = 'pipeline' \| 'agent'`) written through a single upsert path. |
| **M2** | **Append-only `observations`:** Every scanner sighting creates an observation; the parent finding updates without overwriting prior provenance. |
| **M3** | **Event-driven status transitions:** Re-observing a finding never downgrades `validated`, `false_positive`, or `risk_accepted`. |
| **M4** | **Immutable `finding_events`:** Every state transition records `actor`, `from_status`, `to_status`, `reason`, and `scan_id`. |
| **M5** | **Per-owner tenant scoping:** Findings carry `owner_id` so students see only their own results while supervisors/admins view the whole lab. |
| **M6** | **Content-addressed files:** Evidence payloads, artifacts, and HTTP flow bodies live on disk (`<sha[:2]>/<sha>`); PostgreSQL stores hashes, metadata, and structured summaries. |
| **M7** | **Password-only authentication (`G5`/`G6`):** All roles authenticate with username + password (Argon2id, >= 12 chars); legacy PINs are removed. |
| **M8** | **Versioned fingerprints (`v1:`):** Deterministic SHA-256 over `(asset_key, port, protocol, rule_key)` using a data-driven correlation map. |
| **M9** | **No `intel_indicators` table (`G44`):** Focus remains on the 8-stage scan pipeline (plus separate reporting service) and chat-first agent. |
| **M10** | **Strict `owner_id` isolation:** Every user-owned table filters by `owner_id` on student queries. |
| **M11** | **JSON task plan in `agent_sessions.plan`:** Read/written atomically under row lock (`SELECT ... FOR UPDATE`); plan proposal and approval events in `audit_events` record session, revision number, kind, and auto-approval policy metadata (the current plan body lives on `agent_sessions.plan` rather than duplicating full task text per revision in `audit_events`). |
| **M12** | **Structured working memory in `agent_sessions.memory` (`G81`):** Tracks endpoint inventory, open hypotheses, tried/failed actions, activated tools, and archive timestamps under the same session lock. |

## 2. Table Catalog (30 Tables)

### Identity & Access (5 tables)
| Table | Key Columns | Notes |
|---|---|---|
| `users` | `id, username (unique), role (admin\|supervisor\|viewer\|student), display_name, password_hash, must_change, active, email, student_number, group_name, created_at` | Argon2id, >= 12-char password policy; temporary passwords shown once. |
| `sessions` | `id, user_id, refresh_hash, ip, user_agent, created_at, last_seen_at, revoked_at` | Access token 10 min; refresh 12 h; idle timeout 15 min. |
| `lockouts` | `username (pk), failures, locked_until` | Per-username brute-force lockout. |
| `api_tokens` | `id, user_id, name, token_hash, scopes, created_at, last_used_at, revoked_at` | Personal Access Tokens for MCP (`:8444`); displayed once. |
| `user_permission_overrides` | `user_id, action (composite pk), effect (allow\|deny), reason, granted_by, granted_at, expires_at` | Table #30 (`0003_*`, `G93`/`G97`): **account-wide** per-user grants/denies (no `lab_id` column) including `tools.*`; never grants lab membership, never grants mutations to `viewer`, and never bypasses student empty-slice read-only bounds. Per-lab student toggles live in `lab_access.permissions`. |

### Labs & Governance (3 tables)
| Table | Key Columns | Notes |
|---|---|---|
| `labs` | `id, name, owner_id, scope (JSON), roe (JSON incl. autonomy_mode, auto_approve_intrusive, student_slice_policy), exposure (isolated\|internal\|internet\|null), window (JSON), hosts (JSON), authorization (JSON), locked, created_at` | Only `admin` configures `scope`, `roe`, `authorization`, `window`, and `hosts` (`G10`). `student_slice_policy` defaults to `"isolated"` (empty slice until assigned). |
| `lab_access` | `lab_id, user_id, access (owner\|supervisor\|viewer\|student), permissions (JSON), slice (JSON), added_by, added_at` | Composite PK `(lab_id, user_id)`. Student `permissions` never exceed lab `roe`. |
| `lab_requests` | `lab_id, user_id, status (pending\|approved\|rejected), note, requested_at, decided_by, decided_at` | Table #29 (`0002_*`, `G92`): join request grants zero access until approved into `lab_access`. |

### Assets & Enumeration (2 tables)
| Table | Key Columns | Notes |
|---|---|---|
| `assets` | `id, lab_id, address, hostname, criticality (low\|medium\|high\|null), first_seen_scan, last_seen_scan, last_seen_at` | Unique `(lab_id, address)`. |
| `services` | `id, asset_id, port, protocol, name, product, version, banner, first_seen_scan, last_seen_scan, last_seen_at` | Unique `(asset_id, port, protocol)`. |

### Pipeline Scans & Scheduling (4 tables)
| Table | Key Columns | Notes |
|---|---|---|
| `scans` | `id, lab_id, requested_by, schedule_id, status, targets_requested, targets_resolved, techniques, rate_profile, cancel_requested, error, created_at, started_at, finished_at` | Statuses: `queued`, `running`, `awaiting_approval`, `completed`, `partial`, `failed`, `cancelled`. |
| `stage_runs` | `scan_id, stage, status, started_at, finished_at, error, counts (JSON)` | Unique `(scan_id, stage)`. |
| `stage_outputs` | `scan_id, stage, items (JSON)` | Enables crash-safe stage resumption (`R2`). |
| `scan_schedules` | `id, lab_id, owner_id, targets, techniques, rate_profile, kind (hours\|daily\|weekly), every_hours, time_of_day, weekday, next_run, enabled, last_scan_id, pending_scan_id` | At most one pending scan per schedule (`G24`). |

### Findings, Evidence & Approvals (5 tables)
| Table | Key Columns | Notes |
|---|---|---|
| `findings` | `id, lab_id, owner_id, source, fingerprint, asset_id, service_id, title, category, cve, cwe, cvss, band, risk_score, status, remediation_note, accepted_until, first_seen_scan, last_seen_scan, created_at, updated_at` | Unique `(lab_id, owner_id, fingerprint)`. |
| `observations` | `id, scan_id, tool_run_id, finding_id, scanner, rule_id, raw_hash, raw, seen_at` | Links every finding to exact scanner provenance. |
| `finding_events` | `id, finding_id, at, actor, from_status, to_status, reason, scan_id` | Mandatory `reason` on `false_positive` and `risk_accepted`. |
| `evidence` | `id, finding_id, scan_id, kind, sha256, size, path, summary (JSON), created_at` | Students receive `summary`; staff access raw files (`G19`). |
| `approvals` | `id, lab_id, scan_id, tool_run_id, finding_id, technique, target, requested_by, status (pending\|approved\|denied\|expired), decided_by, decided_at, reason, created_at` | Gates intrusive validators and intrusive agent tools. |

### Agent, Tools & Proxy (4 tables)
| Table | Key Columns | Notes |
|---|---|---|
| `agent_sessions` | `id, lab_id, owner_id, title, model_id, mode (plan\|execute\|validate), plan (JSON), plan_rev, approved_rev, plan_approved_at, memory (JSON), status, created_at, last_active_at` | Holds conversation metadata, locked task plan, and working memory. Zero proxy secrets stored (derived via HMAC). |
| `agent_messages` | `id, session_id, role, content, tool_calls (JSON), attachments (JSON), tokens_in, tokens_out, created_at` | `attachments` stores artifact refs for CDR-sanitized multimodal images (`G97`). |
| `tool_runs` | `id, lab_id, owner_id, session_id, task_ref, tool, args (JSON), klass (read\|session\|touch\|intrusive), status, queue, approval_id, result_ref, error, created_at, started_at, finished_at` | Every target-touching run links to its approved `task_ref`. |
| `http_flows` | `id, lab_id, owner_id, session_id, tool_run_id, ts, method, url, host, ip, status, req_headers, resp_headers, req_body_ref, resp_body_ref, content_type, duration_ms, verdict (allowed\|denied), reason, meta (JSON)` | Recorded by `ProxyGate`; `meta` captures CDP initiator, context name, and console/CSP telemetry. |

### Operations, Audit & Reporting (7 tables)
| Table | Key Columns | Notes |
|---|---|---|
| `audit_events` | `seq (pk), ts, actor, actor_type, lab_id, session_id, ip, action, data (JSON), prev, hash` | SHA-256 hash-chained; protected for non-owner roles via `0003_*` `REVOKE` + `BEFORE UPDATE OR DELETE` trigger (`G23`/`G93`). Hardening against `TRUNCATE` requires a separate ADR-approved forward migration (`0004_*`). |
| `audit_head` | `id=1, seq, hash` | Serializes concurrent hash-chain writes via row lock. |
| `alerts` | `id, lab_id, kind, severity, message, created_at, acked_by, acked_at` | `finding_high`, `regression`, `scan_failed`, `schedule_skipped`, `approval_requested`. |
| `events` | `id, lab_id, kind, data, created_at` | Event stream replay backing real-time WebSocket updates. |
| `reports` | `id, lab_id, owner_id, scan_id, kind (executive\|technical), path, sha256, created_by, created_at` | Integrity-hashed Markdown reports (`G20`/`G25`). |
| `ai_outputs` | `id, kind (explain\|summary), subject, provider, model, prompt_version, output (JSON), tokens_in, tokens_out, created_at` | Cached one-shot AI explanations/summaries. |
| `llm_usage` | `id, user_id, lab_id, at, kind, provider, model, tokens_in, tokens_out, cost` | Token budget accounting (`lab_id` nullable on lab deletion). |

## 3. Finding Lifecycle State Machine

```mermaid
stateDiagram-v2
  [*] --> detected: new observation
  detected --> validated: stage 6 / retest
  detected --> false_positive: supervisor + reason
  detected --> risk_accepted: supervisor + reason + expiry
  validated --> fixed: clean retest + sign-off
  detected --> not_observed: completed rescan missed it
  validated --> not_observed
  not_observed --> detected: new observation
  not_observed --> fixed: sign-off after clean retest
  fixed --> detected: regression
  risk_accepted --> detected: accepted_until expired (beat)
```

## 4. Risk Scoring Model (`G1`)

- **Formula:** `risk_score = CVSS × criticality × exposure` (custom project prioritization model displayed alongside raw CVSS).
- **Weights:** `criticality`: `low=0.4`, `medium=0.7`, `high=1.0`, unset=`1.0`. `exposure`: `isolated=0.4`, `internal=0.7`, `internet=1.0`, unset=`1.0`.
- **Severity band:** Always computed from raw **CVSS** (`Critical >= 9.0`, `High >= 7.0`, `Medium >= 4.0`, `Low > 0`, `Info = 0`), while `risk_score` orders remediation priority within a lab.
- **Deduplication (`v1:`):** `fingerprint = "v1:" + sha256(asset_key | port | protocol | rule_key)[:32]`. Pipeline and agent findings share the exact same deduplication key.
