# Architecture, Ownership Boundaries & Integration Notes

## Member 4 Pipeline (`safe_twin_security_engine`)

`ActionFirewall.mediate()` enforces a 7-stage fail-closed mediation pipeline before any proposal is evaluated or logged:

1. `IDENTITY_ATTRIBUTION` — Requires non-empty `agent_id`, `idempotency_key`, and non-empty `policies` (`POLICY_STATE_UNAVAILABLE` -> `BLOCK`). Binds to server-verified `server_principal` (never trusts self-reported `agent_role`).
2. `ACTION_VALIDATION` — Resolves target in `TwinSnapshot` and normalizes action via `safe_twin_core_engine.normalize_action()`.
3. `SNAPSHOT_BINDING` — Rejects stale snapshots (`STALE_SNAPSHOT` -> `BLOCK`).
4. `REPLAY_CHECK` — Rejects duplicate `(server_principal, idempotency_key, request_digest)` (`REPLAY_DETECTED` -> `BLOCK`).
5. `SANDBOX_REHEARSAL` — Runs `SyntheticSandboxRehearsal.rehearse()` (`os_sandbox_available=False`, `isolation_status="synthetic_rehearsal_only"`). Any timeout or failure fails closed (`BLOCK`).
6. `INTELLIGENCE_EVALUATION` — Delegates simulation & policy matching to Member 3's `CoreEngine.evaluate()`. If `engine_available=False` or `SimulationEngineError` is raised, fails closed (`BLOCK`).
7. `POLICY_ENFORCEMENT` — Maps `BLOCK` to `outcome="refused"` (`POLICY_BLOCK`) and `REVIEW`/`AUTHORIZE` to `outcome="evaluated"`, always enforcing `execution_permitted: Literal[False] = False` on both `FirewallDecision` and `FirewallAuditEntry`.

## Cross-Member Integration Boundaries

| Subsystem | Package | Owner | Interface with Member 4 |
|---|---|---|---|
| Simulation & Policy Rules (`POL-DEL-001`, `POL-UNC-002`, `POL-NET-003`, `POL-AUD-005`) | `safe_twin_core_engine` | Member 3 | Imported by `models.py`, `firewall.py`, `sandbox.py` |
| Execution Gate (`ExecutionGateway`, `execution_enabled=False`) | `safetwin_security_infra` | Member 2 | Daemon invokes after `ActionFirewall.mediate()` |
| Hash-Chained Audit (`AuditIntegrityVerifier`) | `safetwin_security_infra` / `safetwin_daemon` | Member 2 | Daemon persists SHA-256 chained `audit_log` rows |
| Windows DPAPI & Token Auth (`WindowsDpapiTokenStore`) | `safetwin_daemon` | Member 2 | Daemon authenticates caller and passes `server_principal` |

## Safety Invariants

- `execution_permitted: Literal[False] = False` on `FirewallDecision` and `FirewallAuditEntry`.
- `os_sandbox_available: Literal[False] = False` on `SandboxEvidence` (synthetic rehearsal only).
- Simulation-only mode: no OS commands, subprocesses, or real infrastructure mutations are performed.

## Local `reference/` Source Attribution (Excluded from Git)

| Local Folder | Original Source Path | Owner | Purpose |
|---|---|---|---|
| `reference/core-engine/` | `st-win-unified-build/vendor/core-engine/` | Member 3 | Local `safe-twin-core-engine` dependency & policy/risk reference |
| `reference/security-infra/` | `st-win-unified-build/packages/security-infra/` | Member 2 | `ExecutionGateway`, `EmergencyDisableController`, `AuditIntegrityVerifier` reference |
| `reference/daemon/` | `st-win-unified-build/packages/daemon/` | Member 2 | `WindowsDpapiTokenStore`, `ScopedCredentialRegistry`, `authorize_request`, SQLite audit reference |
| `reference/legacy-control-execution/` | `Capstone_SAfe_Twin/src/safe_twin/{control,execution}/` | Member 4 (legacy stubs) | Unused 3-line phase stubs (`__all__: list[str] = []`); superseded by `st-win-unified-build` |
