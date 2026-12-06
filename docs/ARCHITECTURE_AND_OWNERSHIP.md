# Architecture, Ownership Boundaries & Verification Status

## 1. Implemented by Member 4 (`src/safe_twin_security_engine/`)

`ActionFirewall.mediate()` (`firewall.py`) executes a 7-stage fail-closed pipeline:

1. `IDENTITY_ATTRIBUTION` — Validates non-empty `agent_id`, `idempotency_key`, and `policies` (`POLICY_STATE_UNAVAILABLE` -> `BLOCK`). Binds to server-verified `server_principal` (never trusts self-reported `agent_role`).
2. `ACTION_VALIDATION` — Resolves target in `TwinSnapshot` and normalizes action via `normalize_action()`.
3. `SNAPSHOT_BINDING` — Rejects stale snapshots (`STALE_SNAPSHOT` -> `BLOCK`).
4. `REPLAY_CHECK` — Rejects duplicate `(server_principal, idempotency_key, request_digest)` (`REPLAY_DETECTED` -> `BLOCK`).
5. `SANDBOX_REHEARSAL` — Runs `SyntheticSandboxRehearsal.rehearse()` (`os_sandbox_available=False`, `isolation_status="synthetic_rehearsal_only"`). Timeouts/failures fail closed (`BLOCK`).
6. `INTELLIGENCE_EVALUATION` — Calls `CoreEngine.evaluate()`. Unavailability or `SimulationEngineError` fails closed (`BLOCK`).
7. `POLICY_ENFORCEMENT` — Maps `BLOCK` -> `outcome="refused"` (`POLICY_BLOCK`) and `REVIEW`/`AUTHORIZE` -> `outcome="evaluated"`, enforcing `execution_permitted: Literal[False] = False` on `FirewallDecision` and `FirewallAuditEntry`.

## 2. Integrated from Other Team Members (`reference/`, excluded from Git)

| Subsystem | Source Path | Owner | Integration Role |
|---|---|---|---|
| Simulation & Policies (`POL-DEL-001`, `POL-UNC-002`, `POL-NET-003`, `POL-AUD-005`) | `reference/core-engine/` | Member 3 | Imported at runtime by `models.py`, `firewall.py`, `sandbox.py` |
| Execution Gate & Hash-Chained Audit (`ExecutionGateway`, `AuditIntegrityVerifier`) | `reference/security-infra/` | Member 2 | Refuses execution (`execution_enabled=False`) & verifies SHA-256 audit chain |
| Windows DPAPI & Scoped Tokens (`WindowsDpapiTokenStore`, `ScopedCredentialRegistry`) | `reference/daemon/` | Member 2 | Protects daemon bearer token via `CryptProtectData` on Windows; handles token expiry & revocation |
| Legacy Phase Stubs | `reference/legacy-control-execution/` | Member 4 (legacy) | Unused 3-line stubs (`__all__: list[str] = []`) superseded by `st-win-unified-build` |

## 3. Tested Locally vs. Not Yet Verified

- **Tested locally (verified):** All 8 unit/policy/SDK tests in `tests/test_security.py` and all 3 integration tests in `tests/test_member4_integrations.py` (`ExecutionGateway`, `AuditIntegrityVerifier`, `WindowsDpapiTokenStore`, `ScopedCredentialRegistry`), plus the 9-scenario `demos/demo_member4_security.py`.
- **Not yet verified in this standalone workspace:** Full FastAPI `daemon` HTTP server (`app.py`, `storage.py`) and cross-domain tests (`domain-twins`, `project-intel`, `ai-agent`) because those non-Member-4 packages and `fastapi` are not installed in this isolated environment.
