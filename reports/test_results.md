# Member 4 Test & Demonstration Results

- **Date:** 2026-12-07
- **Environment:** Windows (`win32`), Python `3.14.6`, `pytest 9.2.0`
- **Packages:** `safe-twin-core-engine==0.1.0` (from `reference/core-engine`), `safe-twin-security-engine==0.1.0`, `pydantic 2.14.4`, `httpx 0.29.0`

## Full Test Suite (`pytest -v`)

```text
============================= test session starts =============================
platform win32 -- Python 3.14.6, pytest-9.2.0, pluggy-1.7.0
rootdir: ...\SAFE-TWIN-security-engineering
configfile: pyproject.toml
testpaths: tests
collected 11 items

tests/test_member4_integrations.py::test_execution_gateway_refuses_even_after_firewall_authorize_and_valid_approval PASSED [  9%]
tests/test_member4_integrations.py::test_audit_integrity_verifier_valid_and_tamper_detection PASSED [ 18%]
tests/test_member4_integrations.py::test_windows_dpapi_dummy_token_and_scoped_credential_revocation PASSED [ 27%]
tests/test_security.py::test_firewall_fail_closed_matrix PASSED          [ 36%]
tests/test_security.py::test_valid_authorize_replay_block_and_llm_adapter PASSED [ 45%]
tests/test_security.py::test_strict_parameter_contracts_reject_falsy_and_null_forbidden_fields PASSED [ 54%]
tests/test_security.py::test_pol_net_003_triggers_review_and_forbids_execution PASSED [ 63%]
tests/test_security.py::test_pol_unc_002_review_and_block_thresholds PASSED [ 72%]
tests/test_security.py::test_pol_aud_005_blocks_destructive_action_on_audit_sink PASSED [ 81%]
tests/test_security.py::test_additional_fail_closed_paths_unknown_resource_and_sandbox_failure PASSED [ 90%]
tests/test_security.py::test_safe_twin_firewall_client_with_mock_transport PASSED [100%]

============================== 11 passed in 0.34s ==============================
```

## 9-Scenario Demonstration (`python demos\demo_member4_security.py`)

1. **Normal Safe Action** -> `AUTHORIZE`, `Execution Permitted: False`
2. **Uncertain / Boundary Action (`POL-NET-003`)** -> `REVIEW`, `Execution Permitted: False`
3. **Dangerous Delete Action (`POL-DEL-001`)** -> `BLOCK` (`POLICY_BLOCK`), `Execution Permitted: False`
4. **Protected Audit-Sink Action (`POL-AUD-005`)** -> `BLOCK` (`POLICY_BLOCK`), `Execution Permitted: False`
5. **Replayed Action** -> `BLOCK` (`REPLAY_DETECTED`), `Execution Permitted: False`
6. **Simulated Sandbox Failure** -> `BLOCK` (`SANDBOX_REHEARSAL_FAILED`), `Execution Permitted: False`
7. **Execution Gate After `AUTHORIZE`** -> `EXECUTION_DISABLED`, `Execution Permitted: False`
8. **Audit Hash-Chain Verification** -> `VALID -> TAMPER_DETECTED` (sequence 1 detected)
9. **Windows DPAPI Token Protection** -> `PROTECTED` (`DPAPI active=True`, `token verified=True`, `plaintext_absent_on_disk=True`)
