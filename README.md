# SAFE-TWIN Security Engineering (Member 4)

Independent development workspace for **Member 4: Security Policy Engine, Risk Governance, and Trusted Execution Control** of the SAFE-TWIN capstone project.

## Scope & Ownership

This repository contains **only Member 4's `safe_twin_security_engine` package** (`ActionFirewall`, `SyntheticSandboxRehearsal`, `SafeTwinFirewallClient`, `LlmToolCallAdapter`, `DeterministicDemoAgent`, and strict Pydantic v2 proposal/decision/audit models).

Other SAFE-TWIN subsystems are **not duplicated here** and remain owned by their respective team members:
- **Member 2 (`safetwin-security-infra`, `safetwin-daemon`)**: `ExecutionGateway` (`execution_enabled=False`), `AuditIntegrityVerifier` (SHA-256 hash chain), `WindowsDpapiTokenStore`, `ScopedCredentialRegistry`, and RBAC (`authorize_request`).
- **Member 3 (`safe-twin-core-engine`)**: `CoreEngine` multi-fidelity simulation (`F0`/`F1`/`F2`), heuristic uncertainty scoring, and policy evaluation (`POL-DEL-001`, `POL-UNC-002`, `POL-NET-003`, `POL-IAM-004`, `POL-AUD-005`).

## Structure

- `src/safe_twin_security_engine/` — Core Action Firewall, sandbox rehearsal, models, and agent SDK
- `tests/` — Unit and contract tests (`test_security.py`)
- `demos/` — Reproducible security demonstrations
- `docs/` — Architecture, policy, threat model, and ownership notes
- `reports/` — Recorded test execution outputs

## Setup & Dependencies

`safe-twin-security-engine` depends on `httpx`, `pydantic`, and Member 3's `safe-twin-core-engine` (resolved locally from `reference/core-engine/`, which is excluded from Git).

### Option 1: Using `pip` (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .\reference\core-engine
pip install -e . pytest mypy ruff
pytest -v
```

### Option 2: Using `uv`

```powershell
uv sync
uv run pytest -v
```

*(Optional, for integrated cross-member demos with `ExecutionGateway` or `AuditIntegrityVerifier`, also install `pip install -e .\reference\security-infra`.)*
