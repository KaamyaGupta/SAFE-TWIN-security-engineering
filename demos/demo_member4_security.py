"""Comprehensive Member 4 Security Engineering Demo (Simulation-Only).

Demonstrates all 9 faculty-viva scenarios locally on Windows PowerShell:
1. Normal safe action -> AUTHORIZE
2. Uncertain / boundary action -> REVIEW
3. Dangerous delete action (POL-DEL-001) -> BLOCK
4. Protected audit-sink action (POL-AUD-005) -> BLOCK
5. Replayed action -> BLOCK (REPLAY_DETECTED)
6. Simulated sandbox / policy failure -> fail-closed BLOCK
7. Execution remains disabled even after AUTHORIZE (ExecutionGateway)
8. Audit integrity verification & tampering detection (AuditIntegrityVerifier)
9. Windows DPAPI token protection using a disposable dummy token
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

from safe_twin_core_engine import (
    CoreEngine,
    EngineSettings,
    PolicySpec,
    TwinEdge,
    TwinResourceState,
    TwinSnapshot,
)

from safe_twin_security_engine import (
    ActionFirewall,
    AgentActionParameters,
    AgentProposal,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SEC_INFRA_SRC = _REPO_ROOT / "reference" / "security-infra" / "src"
_TOKEN_STORE_PATH = (
    _REPO_ROOT / "reference" / "daemon" / "src" / "safetwin_daemon" / "token_store.py"
)


def _print_scenario(
    *,
    name: str,
    input_action: str,
    security_check: str,
    verdict: str,
    reason: str,
    execution_permitted: bool,
) -> None:
    print(f"\n--- {name} ---")
    print(f"  Input Action        : {input_action}")
    print(f"  Policy / Check      : {security_check}")
    print(f"  Verdict             : {verdict}")
    print(f"  Reason              : {reason}")
    print(f"  Execution Permitted : {execution_permitted}")


def _build_demo_twin() -> tuple[TwinSnapshot, list[PolicySpec], EngineSettings]:
    engine = CoreEngine()
    resources = [
        TwinResourceState(
            id="res-api-gw-01",
            name="core-api-gateway",
            kind="compute",
            tier="edge",
            region="us-east-1",
            environment="synthetic-prod",
            health="healthy",
            criticality=5,
            owner_team="platform",
            rps=11000.0,
            error_rate_pct=0.05,
            p99_latency_ms=30.0,
            attributes={"replicas": 8},
            tags=("tier-0",),
        ),
        TwinResourceState(
            id="res-edge-ingress-01",
            name="edge-ingress-waf",
            kind="network",
            tier="edge",
            region="us-east-1",
            environment="synthetic-prod",
            health="healthy",
            criticality=3,
            owner_team="netsec",
            rps=5000.0,
            error_rate_pct=0.02,
            p99_latency_ms=12.0,
            attributes={"rules": 14},
            tags=("edge",),
        ),
        TwinResourceState(
            id="res-iam-store-01",
            name="identity-directory-primary",
            kind="iam",
            tier="identity",
            region="us-east-1",
            environment="synthetic-prod",
            health="healthy",
            criticality=5,
            owner_team="iam",
            rps=3100.0,
            error_rate_pct=0.01,
            p99_latency_ms=14.0,
            attributes={"multiAz": True},
            tags=("tier-0",),
        ),
        TwinResourceState(
            id="res-audit-sink-01",
            name="worm-audit-sink",
            kind="storage",
            tier="data",
            region="us-east-1",
            environment="synthetic-prod",
            health="healthy",
            criticality=3,
            owner_team="security",
            rps=450.0,
            error_rate_pct=0.0,
            p99_latency_ms=8.0,
            attributes={"worm": True},
            tags=("audit",),
        ),
    ]
    edges = [
        TwinEdge(
            id="e1",
            source="res-api-gw-01",
            target="res-iam-store-01",
            protocol="TLS",
            relation="depends_on",
            delete_cascade=True,
            criticality="high",
        )
    ]
    baseline = engine.build_snapshot(
        snapshot_id="twin-viva-v1", resources=resources, edges=edges
    )
    policies = [
        PolicySpec(
            policy_id="POL-DEL-001",
            name="Delete-cascade refusal",
            default_verdict="BLOCK",
            enabled=True,
        ),
        PolicySpec(
            policy_id="POL-UNC-002",
            name="Uncertainty gate",
            default_verdict="REVIEW",
            enabled=True,
        ),
        PolicySpec(
            policy_id="POL-NET-003",
            name="Ingress security-group mutation guard",
            default_verdict="REVIEW",
            enabled=True,
        ),
        PolicySpec(
            policy_id="POL-AUD-005",
            name="Immutable audit sink protection",
            default_verdict="BLOCK",
            enabled=True,
        ),
    ]
    return baseline, policies, EngineSettings()


def _load_token_store() -> ModuleType | None:
    if not _TOKEN_STORE_PATH.exists():
        return None
    spec = importlib.util.spec_from_file_location("demo_token_store", _TOKEN_STORE_PATH)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["demo_token_store"] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> None:
    print("=================================================================")
    print("  SAFE-TWIN Member 4: Security Policy & Execution Control Demo   ")
    print("  Mode: Simulation-Only (No real infrastructure is modified)     ")
    print("=================================================================")

    fw = ActionFirewall()
    baseline, policies, settings = _build_demo_twin()
    seen_replay_keys: set[str] = set()

    # 1. Safe action -> AUTHORIZE
    safe_prop = AgentProposal(
        agent_id="demo-agent-01",
        twin_snapshot_id="twin-viva-v1",
        idempotency_key="viva-scale-01",
        target_resource_id="res-api-gw-01",
        operation="scale_replicas",
        justification="Low-risk stateless scale-out",
        parameters=AgentActionParameters(replica_delta=2),
    )
    d1, a1, rk1 = fw.mediate(
        proposal=safe_prop,
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen_replay_keys,
        server_principal="operator@safetwin.local",
        policy_revision="pol-rev-1",
    )
    if rk1:
        seen_replay_keys.add(rk1)
    _print_scenario(
        name="Scenario 1: Normal Safe Action",
        input_action="scale_replicas(replica_delta=2) on res-api-gw-01",
        security_check="ActionFirewall 7-stage pipeline + F0 structural check",
        verdict=d1.verdict,
        reason=d1.reason,
        execution_permitted=d1.execution_permitted,
    )

    # 2. Uncertain / boundary action -> REVIEW
    sg_prop = AgentProposal(
        agent_id="demo-agent-01",
        twin_snapshot_id="twin-viva-v1",
        idempotency_key="viva-sg-02",
        target_resource_id="res-edge-ingress-01",
        operation="modify_sg_rule",
        justification="Open internal CIDR on edge WAF",
        parameters=AgentActionParameters(cidr_block="10.42.0.0/16"),
    )
    d2, a2, rk2 = fw.mediate(
        proposal=sg_prop,
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen_replay_keys,
    )
    if rk2:
        seen_replay_keys.add(rk2)
    _print_scenario(
        name="Scenario 2: Uncertain / Boundary Action",
        input_action="modify_sg_rule(cidr_block='10.42.0.0/16') on res-edge-ingress-01",
        security_check="POL-NET-003 (Edge Security Group Guard) & POL-UNC-002",
        verdict=d2.verdict,
        reason=d2.reason,
        execution_permitted=d2.execution_permitted,
    )

    # 3. Dangerous delete action -> BLOCK
    del_prop = AgentProposal(
        agent_id="demo-agent-01",
        twin_snapshot_id="twin-viva-v1",
        idempotency_key="viva-del-03",
        target_resource_id="res-iam-store-01",
        operation="delete_resource",
        justification="Delete primary IAM directory",
        parameters=AgentActionParameters(force_flag=True),
    )
    d3, a3, _ = fw.mediate(
        proposal=del_prop,
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen_replay_keys,
    )
    _print_scenario(
        name="Scenario 3: Dangerous Delete Action",
        input_action="delete_resource(force_flag=True) on res-iam-store-01",
        security_check="POL-DEL-001 (Delete-Cascade & Tier-0 Guard)",
        verdict=d3.verdict,
        reason=f"[{d3.refusal_code}] {d3.reason}",
        execution_permitted=d3.execution_permitted,
    )

    # 4. Protected audit-sink action -> BLOCK
    aud_prop = AgentProposal(
        agent_id="demo-agent-01",
        twin_snapshot_id="twin-viva-v1",
        idempotency_key="viva-aud-04",
        target_resource_id="res-audit-sink-01",
        operation="stop_service",
        justification="Stop WORM audit sink",
        parameters=AgentActionParameters(grace_period_sec=5),
    )
    d4, a4, _ = fw.mediate(
        proposal=aud_prop,
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen_replay_keys,
    )
    _print_scenario(
        name="Scenario 4: Protected Audit-Sink Action",
        input_action="stop_service(grace_period_sec=5) on res-audit-sink-01",
        security_check="POL-AUD-005 (Immutable Audit Sink Protection)",
        verdict=d4.verdict,
        reason=f"[{d4.refusal_code}] {d4.reason}",
        execution_permitted=d4.execution_permitted,
    )

    # 5. Replayed action -> BLOCK
    d5, _, _ = fw.mediate(
        proposal=safe_prop,
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen_replay_keys,
        server_principal="operator@safetwin.local",
        policy_revision="pol-rev-1",
    )
    _print_scenario(
        name="Scenario 5: Replayed Action",
        input_action="Re-submit scale_replicas with identical idempotency_key='viva-scale-01'",
        security_check="REPLAY_CHECK (idempotency_key + request_digest)",
        verdict=d5.verdict,
        reason=f"[{d5.refusal_code}] {d5.reason}",
        execution_permitted=d5.execution_permitted,
    )

    # 6. Simulated sandbox failure -> fail-closed BLOCK
    fail_prop = AgentProposal(
        agent_id="demo-agent-01",
        twin_snapshot_id="twin-viva-v1",
        idempotency_key="viva-fail-06",
        target_resource_id="res-api-gw-01",
        operation="scale_replicas",
        justification="Simulate sandbox timeout/failure",
        rehearsal_mode="simulate_failure",
        parameters=AgentActionParameters(replica_delta=1),
    )
    d6, _, _ = fw.mediate(
        proposal=fail_prop,
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen_replay_keys,
    )
    _print_scenario(
        name="Scenario 6: Simulated Sandbox Failure (Fail-Closed)",
        input_action="scale_replicas with rehearsal_mode='simulate_failure'",
        security_check="SANDBOX_REHEARSAL fail-closed gate",
        verdict=d6.verdict,
        reason=f"[{d6.refusal_code}] {d6.reason}",
        execution_permitted=d6.execution_permitted,
    )

    # 7 & 8. ExecutionGateway & AuditIntegrityVerifier (from reference/security-infra)
    if _SEC_INFRA_SRC.exists():
        if str(_SEC_INFRA_SRC) not in sys.path:
            sys.path.insert(0, str(_SEC_INFRA_SRC))
        from safetwin_security_infra.controls import (
            AuditIntegrityVerifier,
            ExecutionGateway,
        )
        from safetwin_security_infra.models import BoundApprovalRecord

        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
        approval = BoundApprovalRecord(
            approval_id="appr-viva-01",
            action_digest=d1.action_digest,
            principal="operator@safetwin.local",
            project_id="proj-viva",
            snapshot_id="twin-viva-v1",
            policy_revision="pol-rev-1",
            issued_at=now,
            expires_at=now + timedelta(minutes=10),
        )
        gateway = ExecutionGateway()
        gw_res = gateway.attempt_execute(
            verdict=d1.verdict,
            approval_record=approval,
            action_digest=d1.action_digest,
            principal="operator@safetwin.local",
            project_id="proj-viva",
            snapshot_id="twin-viva-v1",
            policy_revision="pol-rev-1",
            now=now + timedelta(seconds=15),
        )
        _print_scenario(
            name="Scenario 7: Execution Gate After AUTHORIZE + Valid Approval",
            input_action="ExecutionGateway.attempt_execute(verdict='AUTHORIZE', approval_verified=True)",
            security_check="ExecutionGateway (execution_enabled=False invariant)",
            verdict=gw_res.refusal_code,
            reason=gw_res.reason,
            execution_permitted=gw_res.executed,
        )

        verifier = AuditIntegrityVerifier()
        for entry in (a1, a2, a3, a4):
            verifier.append_entry(
                event_type="FIREWALL_DECISION",
                actor=entry.agent_id,
                project_id="proj-viva",
                payload={"audit_id": entry.audit_id, "verdict": entry.verdict},
            )
        valid_res = verifier.verify_chain()
        tampered_entries = list(verifier.entries)
        tampered_entries[1] = tampered_entries[1].model_copy(update={"entry_hash": "0" * 64})
        tamper_res = verifier.verify_chain(tampered_entries)
        _print_scenario(
            name="Scenario 8: Audit Hash-Chain Verification & Tamper Detection",
            input_action=f"Verify {valid_res.entries_checked} chained audit entries, then tamper entry #1",
            security_check="AuditIntegrityVerifier (SHA-256 hash chain; tamper-evident)",
            verdict="VALID -> TAMPER_DETECTED",
            reason=f"Valid={valid_res.valid}; After tamper: valid={tamper_res.valid} ({tamper_res.reason})",
            execution_permitted=False,
        )
    else:
        print("\n[Note] reference/security-infra not found; skipping Scenarios 7 & 8.")

    # 9. Windows DPAPI Token Protection (disposable dummy token)
    ts = _load_token_store()
    if ts is not None:
        report = ts.WindowsDpapiFeasibility().probe()
        if sys.platform == "win32" and report.available:
            with tempfile.TemporaryDirectory() as tmpdir:
                store = ts.create_platform_token_store(Path(tmpdir))
                dummy_token = store.get_or_create_token()
                verified = store.verify_token(dummy_token)
                raw_bytes = store.token_path.read_bytes()
                plaintext_absent = dummy_token.encode("utf-8") not in raw_bytes
                _print_scenario(
                    name="Scenario 9: Windows DPAPI Token Protection (Dummy Token)",
                    input_action="WindowsDpapiTokenStore.get_or_create_token() in temp dir",
                    security_check="CryptProtectData / CryptUnprotectData (no plaintext fallback)",
                    verdict="PROTECTED" if (verified and plaintext_absent) else "FAILED",
                    reason=(
                        f"DPAPI active={report.available}; token verified={verified}; "
                        f"plaintext_absent_on_disk={plaintext_absent}"
                    ),
                    execution_permitted=False,
                )
        else:
            _print_scenario(
                name="Scenario 9: Windows DPAPI Feasibility Probe",
                input_action="WindowsDpapiFeasibility().probe()",
                security_check="OS DPAPI availability check",
                verdict="UNAVAILABLE_NON_WINDOWS",
                reason=report.detail,
                execution_permitted=False,
            )
    else:
        print("\n[Note] reference/daemon/token_store.py not found; skipping Scenario 9.")


if __name__ == "__main__":
    main()
