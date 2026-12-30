# Test specifications

Data, not code. Each file states what the system must do, taken from `docs/architecture/`.
Six fixtures are loaded directly via `tests.conftest.spec(...)` so rules stay synchronized;
`isolation.json` documents tenant-isolation expectations mirrored by direct assertions in the API/service suites.

| File | Rule | Doc | Used by |
|---|---|---|---|
| `risk.json` | band and risk score | 02 section 4 | `tests/unit/domain/test_risk.py` |
| `finding_state.json` | finding state machine | 02 section 3 | `tests/unit/domain/test_finding_state.py` |
| `scope.json` | scope on IPs, exclusions, slice | 01 R1, R5; 01 section 4 | `tests/unit/domain/test_scope.py` |
| `agent_plan.json` | task contract and modes | 04 section 4 | `tests/unit/domain/test_agent_plan.py` |
| `planning.json` | recon loop and planning scenarios | 04 sections 3–4 | `tests/agent/test_planning.py` |
| `rbac.json` | role by action | 03 section 2 | `tests/services/test_policy.py` |
| `isolation.json` | user B never reads user A's data (reference fixture; cases enumerated directly in tests) | 03 section 2; 04 section 1 | `tests/api/test_rbac.py`, `tests/services/test_agent.py` |
