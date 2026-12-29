# Test specifications

Data, not code. Each file states what the system must do, taken from `docs/architecture/`.
The tests load these files, so a rule changes in one place. If a file and a doc disagree,
the doc wins and the file is fixed.

| File | Rule | Doc | Used by |
|---|---|---|---|
| `risk.json` | band and risk score | 02 section 6 | T3.2 |
| `finding_state.json` | finding state machine | 02 section 5 | T3.3 |
| `scope.json` | scope on IPs, exclusions, slice | 01 R1, R5; 03 section 6 | T3.4, T6.3 |
| `agent_plan.json` | task contract and modes | 04 section 4 | T3.7, T9.3, T9.10 |
| `planning.json` | recon loop and planning scenarios | 04 section 4.1 | T9.11, T9.13 |
| `rbac.json` | role by action | 03 section 2 | T7.5 |
| `isolation.json` | user B never reads user A's data | 04 section 5 | T7.5, T9.1, T13.2 |
