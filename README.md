# SAFE-TWIN Security Engineering (Member 4)

Independent development and verification workspace for **Member 4: Security Policy Engine, Risk Governance, and Trusted Execution Control** of the SAFE-TWIN capstone project.

## Purpose & Scope

SAFE-TWIN evaluates AI-proposed infrastructure changes inside a deterministic digital twin before any real action is ever considered. Member 4's subsystem enforces the **fail-closed `ActionFirewall` mediation pipeline** and guarantees **simulation-only execution** (`execution_permitted = False`, `execution_enabled = False`).

### Ownership Separation
- **Implemented by Member 4 (`src/safe_twin_security_engine/`):** `ActionFirewall` (7-stage mediation), `SyntheticSandboxRehearsal`, `AgentProposal` / `FirewallDecision` / `FirewallAuditEntry` models, `LlmToolCallAdapter`, `SafeTwinFirewallClient`, `DeterministicDemoAgent`.
- **Integrated from Team Modules (`reference/`, excluded from Git):**
  - Member 3 (`reference/core-engine/`): `CoreEngine`, heuristic uncertainty, and policy rules (`POL-DEL-001`, `POL-UNC-002`, `POL-NET-003`, `POL-AUD-005`).
  - Member 2 (`reference/security-infra/` & `reference/daemon/`): `ExecutionGateway`, `EmergencyDisableController`, `AuditIntegrityVerifier`, `WindowsDpapiTokenStore`, `ScopedCredentialRegistry`.

## Repository Structure

- `src/safe_twin_security_engine/` — Member 4 package
- `tests/` — Unit tests (`test_security.py`) & cross-module integration tests (`test_member4_integrations.py`)
- `demos/` — Local Windows PowerShell demonstrations (`demo_member4_security.py`, `demo_firewall.py`)
- `docs/` — Architecture/ownership, checklist, and viva guide (`VIVA_EXPLANATION.md`)
- `reports/` — Recorded test and demo outputs (`test_results.md`)

## Local Setup, Testing & Demonstration (Windows PowerShell)

```powershell
# 1. Create and activate virtual environment (if not already created)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .\reference\core-engine -e . pytest

# 2. Run the full Member 4 unit & integration test suite (11 tests)
.\.venv\Scripts\python.exe -m pytest -v

# 3. Run the 9-scenario faculty viva demonstration
.\.venv\Scripts\python.exe demos\demo_member4_security.py
```
