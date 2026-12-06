# Member 4 Development Checklist

### Completed & Verified Locally
- [x] `POL-NET-003` (`REVIEW`) test (`test_pol_net_003_triggers_review_and_forbids_execution`)
- [x] `POL-UNC-002` (`REVIEW` >= 0.20 and `BLOCK` >= 0.35) threshold tests (`test_pol_unc_002_review_and_block_thresholds`)
- [x] `POL-AUD-005` (`BLOCK`) test (`test_pol_aud_005_blocks_destructive_action_on_audit_sink`)
- [x] `SafeTwinFirewallClient` HTTP `MockTransport` tests (`test_safe_twin_firewall_client_with_mock_transport`)
- [x] `execution_permitted=False` invariant checks across `AUTHORIZE`, `REVIEW`, and `BLOCK`
- [x] Replay refusal & fail-closed tests (`REPLAY_DETECTED`, `UNKNOWN_RESOURCE`, `SANDBOX_REHEARSAL_FAILED`, `POLICY_STATE_UNAVAILABLE`)
- [x] `ExecutionGateway` refusal & `EmergencyDisableController` integration test (`test_member4_integrations.py`)
- [x] `AuditIntegrityVerifier` hash-chain & tamper-detection integration test (`test_member4_integrations.py`)
- [x] `WindowsDpapiTokenStore` (dummy token) & `ScopedCredentialRegistry` expiry/revocation test (`test_member4_integrations.py`)
- [x] 9-scenario faculty demonstration (`demos/demo_member4_security.py`) & viva guide (`docs/VIVA_EXPLANATION.md`)

### Remaining / Out of Standalone Scope
- [ ] Full FastAPI daemon end-to-end HTTP suite (lives in Member 2's `daemon` package; requires `fastapi` + all 6 team packages in the unified monorepo).
