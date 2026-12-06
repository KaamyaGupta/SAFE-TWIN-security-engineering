"""Integration tests verifying Member 4 ActionFirewall with reference security-infra & daemon controls."""

from __future__ import annotations

import importlib.util
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import pytest
from safe_twin_core_engine import (
    CoreEngine,
    EngineSettings,
    PolicySpec,
    TwinResourceState,
)

from safe_twin_security_engine import (
    ActionFirewall,
    AgentActionParameters,
    AgentProposal,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SEC_INFRA_SRC = _REPO_ROOT / "reference" / "security-infra" / "src"
_TOKEN_STORE_PATH = _REPO_ROOT / "reference" / "daemon" / "src" / "safetwin_daemon" / "token_store.py"

if str(_SEC_INFRA_SRC) not in sys.path:
    sys.path.insert(0, str(_SEC_INFRA_SRC))

from safetwin_security_infra.controls import (  # noqa: E402
    AuditIntegrityVerifier,
    EmergencyDisableController,
    ExecutionGateway,
)
from safetwin_security_infra.models import BoundApprovalRecord  # noqa: E402


def _load_token_store_module() -> ModuleType:
    mod_name = "ref_safetwin_token_store"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, _TOKEN_STORE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_execution_gateway_refuses_even_after_firewall_authorize_and_valid_approval() -> None:
    engine = CoreEngine()
    baseline = engine.build_snapshot(
        snapshot_id="snap-gw-01",
        resources=[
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
            )
        ],
        edges=[],
    )
    policies = [
        PolicySpec(
            policy_id="POL-DEL-001",
            name="Delete-cascade refusal",
            default_verdict="BLOCK",
            enabled=True,
        )
    ]

    fw = ActionFirewall()
    decision, audit, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-gw",
            twin_snapshot_id="snap-gw-01",
            idempotency_key="k-gw-01",
            target_resource_id="res-api-gw-01",
            operation="scale_replicas",
            justification="Safe scale-out",
            parameters=AgentActionParameters(replica_delta=2),
        ),
        baseline=baseline,
        policies=policies,
        settings=EngineSettings(),
        seen_replay_keys=set(),
        server_principal="operator@safetwin.local",
        policy_revision="pol-rev-1",
    )
    assert decision.verdict == "AUTHORIZE"
    assert decision.execution_permitted is False
    assert audit.execution_permitted is False

    now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    approval = BoundApprovalRecord(
        approval_id="appr-gw-01",
        action_digest=decision.action_digest,
        principal="operator@safetwin.local",
        project_id="proj-demo",
        snapshot_id="snap-gw-01",
        policy_revision="pol-rev-1",
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
    )

    gateway = ExecutionGateway()
    assert gateway.execution_enabled is False
    result = gateway.attempt_execute(
        verdict=decision.verdict,
        approval_record=approval,
        action_digest=decision.action_digest,
        principal="operator@safetwin.local",
        project_id="proj-demo",
        snapshot_id="snap-gw-01",
        policy_revision="pol-rev-1",
        now=now + timedelta(seconds=30),
    )
    assert result.executed is False
    assert result.execution_enabled is False
    assert result.approval_verified is True
    assert result.refusal_code == "EXECUTION_DISABLED"

    emergency = EmergencyDisableController()
    emergency.engage(reason="Drill stop", actor="sec-admin")
    gw_emerg = ExecutionGateway(emergency_controller=emergency)
    emerg_res = gw_emerg.attempt_execute(
        verdict=decision.verdict,
        approval_record=approval,
        action_digest=decision.action_digest,
        principal="operator@safetwin.local",
        project_id="proj-demo",
        snapshot_id="snap-gw-01",
        policy_revision="pol-rev-1",
        now=now + timedelta(seconds=30),
    )
    assert emerg_res.executed is False
    assert emerg_res.execution_enabled is False
    assert emerg_res.refusal_code == "EMERGENCY_DISABLED"


def test_audit_integrity_verifier_valid_and_tamper_detection() -> None:
    verifier = AuditIntegrityVerifier()
    assert verifier.tamper_evident_only is True
    assert verifier.requires_trusted_anchor_for_tamper_proof is True

    verifier.append_entry(
        event_type="FIREWALL_DECISION",
        actor="agent-1",
        project_id="proj-demo",
        payload={"verdict": "AUTHORIZE", "execution_permitted": False},
    )
    verifier.append_entry(
        event_type="FIREWALL_DECISION",
        actor="agent-2",
        project_id="proj-demo",
        payload={"verdict": "BLOCK", "execution_permitted": False},
    )
    verifier.append_entry(
        event_type="EXECUTION_REFUSED",
        actor="gateway",
        project_id="proj-demo",
        payload={"execution_enabled": False, "refusal_code": "EXECUTION_DISABLED"},
    )

    ok = verifier.verify_chain()
    assert ok.valid is True
    assert ok.entries_checked == 3

    entries = list(verifier.entries)

    # 1. Tampered entry_hash
    tampered_hash = [
        entries[0],
        entries[1].model_copy(update={"entry_hash": "f" * 64}),
        entries[2],
    ]
    res_hash = verifier.verify_chain(tampered_hash)
    assert res_hash.valid is False
    assert res_hash.broken_at_sequence == 1

    # 2. Broken prev_hash linkage
    broken_prev = [
        entries[0],
        entries[1].model_copy(update={"prev_hash": "a" * 64}),
        entries[2],
    ]
    res_prev = verifier.verify_chain(broken_prev)
    assert res_prev.valid is False
    assert res_prev.broken_at_sequence == 1

    # 3. Sequence inconsistency
    bad_seq = [
        entries[0],
        entries[1].model_copy(update={"sequence": 99}),
        entries[2],
    ]
    res_seq = verifier.verify_chain(bad_seq)
    assert res_seq.valid is False
    assert res_seq.broken_at_sequence == 1

    # 4. Truncated chain
    res_trunc = verifier.verify_chain(entries[:-1])
    assert res_trunc.valid is False


def test_windows_dpapi_dummy_token_and_scoped_credential_revocation(tmp_path: Path) -> None:
    ts = _load_token_store_module()

    report = ts.WindowsDpapiFeasibility().probe()
    if sys.platform == "win32":
        assert report.available is True
        assert report.fallback_store == "WindowsDpapiTokenStore"

        store = ts.create_platform_token_store(tmp_path)
        assert isinstance(store, ts.WindowsDpapiTokenStore)

        dummy_token = store.get_or_create_token()
        assert len(dummy_token) >= 32
        assert store.read_existing_token() == dummy_token
        assert store.verify_token(dummy_token) is True
        assert store.verify_token("wrong-dummy-token") is False

        # Encrypted bytes on disk must NOT equal plaintext token (no plaintext fallback)
        raw_disk_bytes = store.token_path.read_bytes()
        assert dummy_token.encode("utf-8") not in raw_disk_bytes

        # Corrupted DPAPI file must fail closed
        store.token_path.write_bytes(b"corrupted-not-dpapi")
        with pytest.raises(RuntimeError):
            store.read_existing_token()

    # Scoped credential expiry and revocation (cross-platform)
    registry = ts.ScopedCredentialRegistry()
    t0 = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    issued = registry.issue(
        principal_id="demo-agent",
        role="agent",
        ttl_seconds=60,
        now=t0,
    )
    assert registry.verify(issued.token, now=t0 + timedelta(seconds=10)) is not None
    assert registry.verify(issued.token, now=t0 + timedelta(seconds=61)) is None

    assert registry.revoke_token(issued.token) is True
    assert registry.verify(issued.token, now=t0 + timedelta(seconds=10)) is None

    issued2 = registry.issue(principal_id="demo-agent", role="agent", ttl_seconds=60, now=t0)
    assert registry.revoke_principal("demo-agent") == 1
    assert registry.verify(issued2.token, now=t0 + timedelta(seconds=10)) is None
