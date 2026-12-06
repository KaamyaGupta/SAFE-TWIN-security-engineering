# Member 4 Viva Explanation Guide

## 1. My Role in Simple Words
I am **Member 4 (Security Policy Engine, Risk Governance & Trusted Execution Control)**. Whenever an AI agent proposes an infrastructure change in SAFE-TWIN, my `ActionFirewall` intercepts it, validates identity and parameters, binds it to the current digital-twin snapshot, blocks replays, runs a synthetic dry-run rehearsal, and evaluates security policies (`POL-DEL-001`, `POL-UNC-002`, `POL-NET-003`, `POL-AUD-005`) to produce a deterministic verdict (`AUTHORIZE`, `REVIEW`, or `BLOCK`) while keeping real execution permanently disabled.

## 2. The 7-Stage `ActionFirewall` Pipeline
1. **Identity Attribution:** Checks non-empty `agent_id`, `idempotency_key`, and non-empty `policies`; binds to `server_principal` (ignores spoofed `agent_role`).
2. **Action Validation:** Verifies target exists in `TwinSnapshot` and normalizes parameters strictly.
3. **Snapshot Binding:** Rejects stale twin snapshots (`STALE_SNAPSHOT`).
4. **Replay Check:** Blocks duplicate `(server_principal, idempotency_key, request_digest)` (`REPLAY_DETECTED`).
5. **Synthetic Sandbox Rehearsal:** Runs `SyntheticSandboxRehearsal` (`os_sandbox_available=False`); timeouts/faults fail closed.
6. **CoreEngine Evaluation:** Calls Member 3's `CoreEngine.evaluate()` for multi-fidelity simulation and policy matching.
7. **Policy Enforcement:** Enforces `BLOCK` -> `refused`, `AUTHORIZE`/`REVIEW` -> `evaluated`, and `execution_permitted = False`.

## 3. Verdicts & Uncertainty
- **`AUTHORIZE`**: Low risk, complete evidence, no policy violations. Still `execution_permitted = False` because SAFE-TWIN is simulation-only.
- **`REVIEW`**: Missing evidence, uncertainty `>= 0.20` (`POL-UNC-002`), or sensitive boundary change like edge security-group rules (`POL-NET-003`). Requires human review.
- **`BLOCK`**: Policy violation (`POL-DEL-001` delete-cascade/Tier-0, `POL-AUD-005` audit sink protection), high uncertainty `>= 0.35`, high severity `>= 0.85`, or any failure/replay.

## 4. Supporting Controls (Integrated from Member 2)
- **Execution Safety Gate (`ExecutionGateway`):** Hardcodes `execution_enabled = False` and refuses execution even if `verdict == "AUTHORIZE"` and a valid `BoundApprovalRecord` is provided.
- **Tamper-Evident Audit (`AuditIntegrityVerifier`):** Links audit entries via SHA-256 hash chaining (`prev_hash` -> `entry_hash`). Detects modified payloads, broken links, sequence gaps, and truncation. *Note:* Hash chaining is **tamper-evident**, not **tamper-proof** without an external trusted anchor.
- **Windows DPAPI (`WindowsDpapiTokenStore`):** Encrypts the daemon bearer token at rest using Windows `CryptProtectData` / `CryptUnprotectData` with no plaintext fallback on Windows (on Linux/WSL2, falls back to `LocalFileTokenStore` with `0600` permissions).

## 5. Likely Faculty Viva Questions
1. **Why is `execution_permitted` still `False` when the verdict is `AUTHORIZE`?**
   SAFE-TWIN's approved scope is simulation-only; `AUTHORIZE` means the action passed twin simulation, not that live infrastructure mutation is enabled.
2. **What happens if `CoreEngine` fails or `policies` is empty?**
   `ActionFirewall` fails closed with `BLOCK` (`CORE_ENGINE_UNAVAILABLE` or `POLICY_STATE_UNAVAILABLE`).
3. **Is your audit log tamper-proof?**
   It is *tamper-evident* via SHA-256 hash chaining; full *tamper-proof* guarantees require an external trusted anchor or WORM storage.
4. **Does Windows DPAPI have a plaintext fallback on Windows?**
   No. On `win32`, `create_platform_token_store()` always selects `WindowsDpapiTokenStore` and raises `RuntimeError` if the `.dpapi` file is corrupted.
5. **Can an AI agent spoof `agent_role="super-admin"` to bypass `BLOCK`?**
   No. `ActionFirewall` records `agent_role` as `self_reported_agent_role` only and binds decisions to `server_principal`.
