
# SAFE-TWIN Security Engineering (Member 4)

Independent development and verification workspace for **Member 4: Security Policy Engine, Risk Governance, and Trusted Execution Control** of the SAFE-TWIN capstone project.

## Purpose & Scope

SAFE-TWIN evaluates AI-proposed infrastructure changes inside a deterministic digital twin before any real action is ever considered. Member 4's subsystem enforces the **fail-closed `ActionFirewall` mediation pipeline** and guarantees **simulation-only execution** (`execution_permitted = False`, `execution_enabled = False`).

## Ownership & Contribution

This repository focuses on Member 4's security engineering responsibilities.

Implemented components:
- `ActionFirewall` — 7-stage fail-closed action mediation.
- `SyntheticSandboxRehearsal` — deterministic simulation rehearsal.
- Security models — `AgentProposal`, `FirewallDecision`, and `FirewallAuditEntry`.
- SDK integration — `LlmToolCallAdapter`, `SafeTwinFirewallClient`, and `DeterministicDemoAgent`.
- Integration tests and demonstrations for execution safety, audit integrity, and credential protection.

The workspace also contains integration references used to verify interactions with the wider SAFE-TWIN system. These supporting components are not claimed as original implementations in this repository.


## Repository Structure

- `src/safe_twin_security_engine/` — Member 4 package
- `tests/` — Unit tests (`test_security.py`) and cross-module integration tests (`test_member4_integrations.py`)
- `demos/` — Local Windows PowerShell demonstrations (`demo_member4_security.py`, `demo_firewall.py`)
- `docs/` — Architecture/ownership, development checklist, and viva guide (`VIVA_EXPLANATION.md`)
- `reports/` — Recorded test and demo outputs (`test_results.md`)

## Local Setup, Testing & Demonstration (Windows PowerShell)

The integration tests use supporting team modules under `reference/`. These reference modules are excluded from this independent repository and must be available locally for the cross-module integration tests.

```powershell
# 1. Create and activate the virtual environment (if not already created)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install the package, its reference dependency, and pytest
pip install -e .\reference\core-engine -e . pytest

# 3. Run the full Member 4 unit and integration test suite
.\.venv\Scripts\python.exe -m pytest -v

# 4. Run the 9-scenario faculty viva demonstration
.\.venv\Scripts\python.exe demos\demo_member4_security.py
```
