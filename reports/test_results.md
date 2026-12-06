# Member 4 Test & Demo Report

- **Date:** 2026-12-07
- **Environment:** Windows (`win32`), Python `3.14.6`, `pytest 9.2.0`
- **Dependencies:** `safe-twin-core-engine==0.1.0` (editable from `reference/core-engine`), `safe-twin-security-engine==0.1.0` (editable), `pydantic 2.14.4`, `httpx 0.29.0`

## `pytest -v` Output

```text
============================= test session starts =============================
platform win32 -- Python 3.14.6, pytest-9.2.0, pluggy-1.7.0
rootdir: ...\SAFE-TWIN-security-engineering
configfile: pyproject.toml
testpaths: tests
collected 8 items

tests/test_security.py::test_firewall_fail_closed_matrix PASSED          [ 12%]
tests/test_security.py::test_valid_authorize_replay_block_and_llm_adapter PASSED [ 25%]
tests/test_security.py::test_strict_parameter_contracts_reject_falsy_and_null_forbidden_fields PASSED [ 37%]
tests/test_security.py::test_pol_net_003_triggers_review_and_forbids_execution PASSED [ 50%]
tests/test_security.py::test_pol_unc_002_review_and_block_thresholds PASSED [ 62%]
tests/test_security.py::test_pol_aud_005_blocks_destructive_action_on_audit_sink PASSED [ 75%]
tests/test_security.py::test_additional_fail_closed_paths_unknown_resource_and_sandbox_failure PASSED [ 87%]
tests/test_security.py::test_safe_twin_firewall_client_with_mock_transport PASSED [100%]

============================== 8 passed in 0.85s ==============================
```

## `python demos\demo_firewall.py` Output

```text
=== SAFE-TWIN Member 4 ActionFirewall Demo (Simulation-Only) ===
1. Low-risk scale (AUTHORIZE)
  verdict=AUTHORIZE | outcome=evaluated | refusal_code=None | execution_permitted=False
2. Edge SG mutation POL-NET-003 (REVIEW)
  verdict=REVIEW | outcome=evaluated | refusal_code=None | execution_permitted=False
3. Tier-0 delete POL-DEL-001 (BLOCK)
  verdict=BLOCK | outcome=refused | refusal_code=POLICY_BLOCK | execution_permitted=False
4. Audit sink stop POL-AUD-005 (BLOCK)
  verdict=BLOCK | outcome=refused | refusal_code=POLICY_BLOCK | execution_permitted=False
5. Replay of scenario 1 (BLOCK)
  verdict=BLOCK | outcome=refused | refusal_code=REPLAY_DETECTED | execution_permitted=False
6. Missing policy state fail-closed (BLOCK)
  verdict=BLOCK | outcome=failed | refusal_code=POLICY_STATE_UNAVAILABLE | execution_permitted=False
```
