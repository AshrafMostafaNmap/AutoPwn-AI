---
title: Purple Team Exercise (PTEF v4 Loop)
description: Collaborative Red-to-Blue exercise workflow separating agent tools from operator dashboard/API actions for tabletop planning, ATT&CK-tagged testing, IOC handoff, defensive tuning, and retest delta tracking.
modes: [plan, execute, validate]
services: [http, https, ssh, smb, ftp, redis, mongodb]
---
# Purple Team Exercise (PTEF v4 Loop)

Run every collaborative exercise step strictly inside the approved lab scope, student slice, and locked `R15` plan contract. Keep **agent tools** distinct from **operator dashboard/API actions**:

1. **Scope & Tabletop Expectations (Agent):** Call `list_assets`, `get_coverage`, and `list_findings` to verify in-scope targets. Record expected Blue Team outcomes (`prevented`, `responded`, `detected`, `alerted`, `logged`, or `missed`) and target MITRE ATT&CK technique IDs (e.g., `T1046`, `T1190`, `T1078`) via `remember`.
2. **Announce TTP & Plan Contract (Agent -> Operator approval):** Call `propose_plan` naming exact tools, targets, and ATT&CK IDs in task titles/`why`. Wait for the operator to approve the plan before executing any touch or intrusive task.
3. **Scoped Execution & Evidence (Agent):** Execute approved tasks safely with non-destructive checks. Capture HTTP flows, tool summaries, and content-addressed SHA-256 artifact refs without exposing secrets (`«secret:...»` placeholders only). Persist confirmed findings with `record_agent_finding`.
4. **Red-to-Blue Handoff (Operator Dashboard / API):** Report exact UTC timestamps, target IPs/ports/URLs, tool run IDs, ATT&CK IDs, and SHA-256 evidence hashes in chat so the operator can inspect the Lab IOC Feed via the dashboard or `GET /api/labs/{lab_id}/iocs` (the agent does **not** call REST API endpoints directly).
5. **Defensive Validation & Tuning (Operator Dashboard / API):** Pause while Blue Team checks SIEM/EDR telemetry and records the baseline defensive outcome (`missed`, `logged`, `alerted`, `detected`, `responded`, or `prevented`), detection latency, rule name, and tuning notes in the Findings UI or defensive-outcome API.
6. **Retest & Resilience Delta (Operator Dashboard + Agent Validate):** After Blue Team deploys detections or mitigations, ask the operator to trigger a finding retest in the Findings UI/API (there is no `retest()` agent tool), or approve a `VALIDATE` task running `validate_finding`. Have the operator record the post-tuning outcome to compute `resilience_delta` and export the MITRE ATT&CK Navigator v4.5 layer and SARIF 2.1.0 report for sign-off.