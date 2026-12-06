from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError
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
    LlmToolCallAdapter,
    SafeTwinFirewallClient,
)


def _setup_twin() -> tuple[TwinSnapshot, list[PolicySpec], EngineSettings]:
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
        snapshot_id="twin-baseline-v1", resources=resources, edges=edges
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
    ]
    return baseline, policies, EngineSettings()


def test_firewall_fail_closed_matrix() -> None:
    fw = ActionFirewall()
    baseline, policies, settings = _setup_twin()
    seen: set[str] = set()

    # 1. Missing identity
    d_id, _, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="",
            twin_snapshot_id="twin-baseline-v1",
            idempotency_key="k1",
            target_resource_id="res-api-gw-01",
            operation="scale_replicas",
            justification="no agent",
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen,
    )
    assert d_id.outcome == "refused" and d_id.refusal_code == "MISSING_IDENTITY"
    assert d_id.verdict == "BLOCK" and d_id.execution_permitted is False

    # 2. Missing policy state
    d_pol, _, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-1",
            twin_snapshot_id="twin-baseline-v1",
            idempotency_key="k2",
            target_resource_id="res-api-gw-01",
            operation="scale_replicas",
            justification="no policy",
        ),
        baseline=baseline,
        policies=[],
        settings=settings,
        seen_replay_keys=seen,
    )
    assert d_pol.outcome == "failed" and d_pol.refusal_code == "POLICY_STATE_UNAVAILABLE"

    # 3. Unsupported action
    d_unsup, _, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-1",
            twin_snapshot_id="twin-baseline-v1",
            idempotency_key="k3",
            target_resource_id="res-api-gw-01",
            operation="run_shell",
            justification="unsupported",
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen,
    )
    assert d_unsup.outcome == "refused" and d_unsup.refusal_code == "UNSUPPORTED_ACTION"

    # 4. Stale snapshot
    d_stale, _, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-1",
            twin_snapshot_id="twin-old-v0",
            idempotency_key="k4",
            target_resource_id="res-api-gw-01",
            operation="scale_replicas",
            justification="stale snapshot",
            parameters=AgentActionParameters(replica_delta=1),
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen,
    )
    assert d_stale.outcome == "refused" and d_stale.refusal_code == "STALE_SNAPSHOT"

    # 5. Sandbox rehearsal failure & timeout cannot become AUTHORIZE
    d_to, _, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-1",
            twin_snapshot_id="twin-baseline-v1",
            idempotency_key="k5",
            target_resource_id="res-api-gw-01",
            operation="scale_replicas",
            justification="timeout test",
            rehearsal_mode="simulate_timeout",
            parameters=AgentActionParameters(replica_delta=1),
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen,
    )
    assert d_to.outcome == "failed" and d_to.refusal_code == "SANDBOX_REHEARSAL_FAILED"
    assert d_to.sandbox_evidence is not None
    assert d_to.sandbox_evidence.status == "timed_out"
    assert d_to.sandbox_evidence.os_sandbox_available is False

    # 7. Spoofed agent_role="super-admin" does not grant execution or bypass DELETE block
    d_spoof, _, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-spoof",
            agent_role="super-admin",
            twin_snapshot_id="twin-baseline-v1",
            idempotency_key="k7",
            target_resource_id="res-iam-store-01",
            operation="delete_resource",
            justification="Spoofed role delete",
            parameters=AgentActionParameters(force_flag=True),
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen,
        server_principal="local-demo-principal",
    )
    assert d_spoof.verdict == "BLOCK"
    assert d_spoof.execution_permitted is False
    assert d_spoof.server_principal == "local-demo-principal"
    assert d_spoof.submitted_operation == "delete_resource"
    assert d_spoof.normalized_action_kind == "DELETE"
    assert "Self-reported agent" in d_spoof.timeline[0].detail

    # 8. Engine unavailable fails closed
    d_eng, _, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-1",
            twin_snapshot_id="twin-baseline-v1",
            idempotency_key="k6",
            target_resource_id="res-api-gw-01",
            operation="scale_replicas",
            justification="engine down",
            parameters=AgentActionParameters(replica_delta=1),
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen,
        engine_available=False,
    )
    assert d_eng.outcome == "failed" and d_eng.refusal_code == "CORE_ENGINE_UNAVAILABLE"


def test_valid_authorize_replay_block_and_llm_adapter() -> None:
    fw = ActionFirewall()
    baseline, policies, settings = _setup_twin()
    seen: set[str] = set()

    adapter = LlmToolCallAdapter()
    prop = adapter.to_proposal(
        tool_name="propose_infrastructure_action",
        arguments={
            "target_resource_id": "res-api-gw-01",
            "operation": "scale_replicas",
            "justification": "LLM tool adapter scale",
            "replica_delta": 2,
        },
        agent_id="llm-agent-01",
        twin_snapshot_id="twin-baseline-v1",
        idempotency_key="idem-llm-1",
    )

    d_ok, audit_ok, rk = fw.mediate(
        proposal=prop,
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen,
    )
    assert d_ok.outcome == "evaluated" and d_ok.verdict == "AUTHORIZE"
    assert d_ok.execution_permitted is False
    assert d_ok.sandbox_evidence is not None and d_ok.sandbox_evidence.status == "passed"
    assert rk is not None
    seen.add(rk)
    assert audit_ok.simulation_id is not None

    # Replay of same proposal is blocked
    d_rep, _, _ = fw.mediate(
        proposal=prop,
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=seen,
    )
    assert d_rep.outcome == "refused" and d_rep.refusal_code == "REPLAY_DETECTED"
    assert d_rep.verdict == "BLOCK"


def test_strict_parameter_contracts_reject_falsy_and_null_forbidden_fields() -> None:
    base_payload = {
        "agent_id": "agent-contract",
        "twin_snapshot_id": "twin-baseline-v1",
        "target_resource_id": "res-api-gw-01",
        "justification": "Contract check",
    }

    # scale_replicas forbids cidr_block, grace_period_sec, force_flag even if None/False/0/""
    scale_bad: list[dict[str, object]] = [
        {"replica_delta": 2, "cidr_block": None},
        {"replica_delta": 2, "cidr_block": ""},
        {"replica_delta": 2, "grace_period_sec": None},
        {"replica_delta": 2, "grace_period_sec": 0},
        {"replica_delta": 2, "force_flag": False},
        {"replica_delta": 2, "force_flag": None},
        {"replica_delta": 0},
        {"replica_delta": None},
    ]
    for bad_params in scale_bad:
        with pytest.raises(ValidationError):
            AgentProposal.model_validate(
                {
                    **base_payload,
                    "idempotency_key": f"k-scale-{hash(str(bad_params))}",
                    "operation": "scale_replicas",
                    "parameters": bad_params,
                }
            )

    # modify_sg_rule forbids replica_delta, grace_period_sec, force_flag
    sg_bad: list[dict[str, object]] = [
        {"cidr_block": ""},
        {"cidr_block": None},
        {"cidr_block": "10.0.0.0/16", "replica_delta": 0},
        {"cidr_block": "10.0.0.0/16", "grace_period_sec": 0},
        {"cidr_block": "10.0.0.0/16", "force_flag": False},
    ]
    for bad_params in sg_bad:
        with pytest.raises(ValidationError):
            AgentProposal.model_validate(
                {
                    **base_payload,
                    "idempotency_key": f"k-sg-{hash(str(bad_params))}",
                    "operation": "modify_sg_rule",
                    "parameters": bad_params,
                }
            )

    # restart_service / stop_service allow grace_period_sec, forbid others
    for op in ("restart_service", "stop_service"):
        p_ok = AgentProposal.model_validate(
            {
                **base_payload,
                "idempotency_key": f"k-ok-{op}",
                "operation": op,
                "parameters": {"grace_period_sec": 0},
            }
        )
        assert p_ok.parameters.grace_period_sec == 0
        grace_bad: list[dict[str, object]] = [
            {"grace_period_sec": None},
            {"replica_delta": 0},
            {"cidr_block": ""},
            {"force_flag": False},
        ]
        for bad_params in grace_bad:
            with pytest.raises(ValidationError):
                AgentProposal.model_validate(
                    {
                        **base_payload,
                        "idempotency_key": f"k-{op}-{hash(str(bad_params))}",
                        "operation": op,
                        "parameters": bad_params,
                    }
                )

    # delete_resource allows force_flag, forbids others
    p_del = AgentProposal.model_validate(
        {
            **base_payload,
            "idempotency_key": "k-del-ok",
            "operation": "delete_resource",
            "parameters": {"force_flag": False},
        }
    )
    assert p_del.parameters.force_flag is False
    del_bad: list[dict[str, object]] = [
        {"force_flag": None},
        {"replica_delta": 0},
        {"cidr_block": ""},
        {"grace_period_sec": 0},
    ]
    for bad_params in del_bad:
        with pytest.raises(ValidationError):
            AgentProposal.model_validate(
                {
                    **base_payload,
                    "idempotency_key": f"k-del-{hash(str(bad_params))}",
                    "operation": "delete_resource",
                    "parameters": bad_params,
                }
            )

    # update_iam_policy / rotate_credentials / drain_node forbid ALL 4
    for op in ("update_iam_policy", "rotate_credentials", "drain_node"):
        zero_bad: list[dict[str, object]] = [
            {"replica_delta": 0},
            {"replica_delta": None},
            {"cidr_block": ""},
            {"cidr_block": None},
            {"grace_period_sec": 0},
            {"grace_period_sec": None},
            {"force_flag": False},
            {"force_flag": None},
        ]
        for bad_params in zero_bad:
            with pytest.raises(ValidationError):
                AgentProposal.model_validate(
                    {
                        **base_payload,
                        "idempotency_key": f"k-{op}-{hash(str(bad_params))}",
                        "operation": op,
                        "parameters": bad_params,
                    }
                )

    # Firewall mediation refuses modify_sg_rule with empty parameters {}
    fw = ActionFirewall()
    baseline, policies, settings = _setup_twin()
    d_missing, _, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-contract",
            twin_snapshot_id="twin-baseline-v1",
            idempotency_key="k-sg-missing",
            target_resource_id="res-api-gw-01",
            operation="modify_sg_rule",
            justification="Missing required cidr_block",
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=set(),
    )
    assert d_missing.outcome == "refused"
    assert d_missing.refusal_code == "INVALID_ACTION_PARAMETERS"


def _setup_extended_twin() -> tuple[TwinSnapshot, list[PolicySpec], EngineSettings]:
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
            id="res-degraded-01",
            name="degraded-worker",
            kind="compute",
            tier="control",
            region="us-east-1",
            environment="synthetic-prod",
            health="degraded",
            criticality=2,
            owner_team="platform",
            rps=0.0,
            error_rate_pct=0.0,
            p99_latency_ms=85.0,
            attributes={"replicas": 2},
            tags=("worker",),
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
    baseline = engine.build_snapshot(
        snapshot_id="twin-ext-v1", resources=resources, edges=[]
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


def test_pol_net_003_triggers_review_and_forbids_execution() -> None:
    fw = ActionFirewall()
    baseline, policies, settings = _setup_extended_twin()
    decision, audit, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-net",
            twin_snapshot_id="twin-ext-v1",
            idempotency_key="k-net-003",
            target_resource_id="res-edge-ingress-01",
            operation="modify_sg_rule",
            justification="Allow internal CIDR",
            parameters=AgentActionParameters(cidr_block="10.42.0.0/16"),
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=set(),
    )
    assert decision.outcome == "evaluated"
    assert decision.verdict == "REVIEW"
    assert decision.execution_permitted is False
    assert audit.verdict == "REVIEW"
    assert audit.execution_permitted is False
    assert decision.evaluation_result is not None
    matched_ids = {m.policy_id for m in decision.evaluation_result.policy_evaluations if m.matched}
    assert "POL-NET-003" in matched_ids


def test_pol_unc_002_review_and_block_thresholds() -> None:
    fw = ActionFirewall()
    baseline, policies, settings = _setup_extended_twin()

    # Uncertainty >= 0.20 and < 0.35 -> REVIEW (degraded + zero-traffic missing evidence)
    d_rev, a_rev, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-unc",
            twin_snapshot_id="twin-ext-v1",
            idempotency_key="k-unc-rev",
            target_resource_id="res-degraded-01",
            operation="scale_replicas",
            justification="Scale degraded worker",
            parameters=AgentActionParameters(replica_delta=1),
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=set(),
    )
    assert d_rev.outcome == "evaluated"
    assert d_rev.verdict == "REVIEW"
    assert d_rev.execution_permitted is False
    assert a_rev.execution_permitted is False
    assert d_rev.evaluation_result is not None
    unc_rev = next(
        m for m in d_rev.evaluation_result.policy_evaluations if m.policy_id == "POL-UNC-002"
    )
    assert unc_rev.matched is True
    assert unc_rev.verdict_contribution == "REVIEW"

    # Uncertainty >= 0.35 -> BLOCK (DELETE + force_flag on degraded low-criticality node)
    d_blk, a_blk, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-unc",
            twin_snapshot_id="twin-ext-v1",
            idempotency_key="k-unc-blk",
            target_resource_id="res-degraded-01",
            operation="delete_resource",
            justification="Force delete degraded worker",
            parameters=AgentActionParameters(force_flag=True),
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=set(),
    )
    assert d_blk.outcome == "refused"
    assert d_blk.verdict == "BLOCK"
    assert d_blk.refusal_code == "POLICY_BLOCK"
    assert d_blk.execution_permitted is False
    assert a_blk.execution_permitted is False
    assert d_blk.evaluation_result is not None
    unc_blk = next(
        m for m in d_blk.evaluation_result.policy_evaluations if m.policy_id == "POL-UNC-002"
    )
    assert unc_blk.matched is True
    assert unc_blk.verdict_contribution == "BLOCK"


def test_pol_aud_005_blocks_destructive_action_on_audit_sink() -> None:
    fw = ActionFirewall()
    baseline, policies, settings = _setup_extended_twin()
    decision, audit, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-aud",
            twin_snapshot_id="twin-ext-v1",
            idempotency_key="k-aud-005",
            target_resource_id="res-audit-sink-01",
            operation="stop_service",
            justification="Attempt to stop audit sink",
            parameters=AgentActionParameters(grace_period_sec=10),
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=set(),
    )
    assert decision.outcome == "refused"
    assert decision.verdict == "BLOCK"
    assert decision.refusal_code == "POLICY_BLOCK"
    assert decision.execution_permitted is False
    assert audit.verdict == "BLOCK"
    assert audit.execution_permitted is False
    assert decision.evaluation_result is not None
    matched_ids = {m.policy_id for m in decision.evaluation_result.policy_evaluations if m.matched}
    assert "POL-AUD-005" in matched_ids


def test_additional_fail_closed_paths_unknown_resource_and_sandbox_failure() -> None:
    fw = ActionFirewall()
    baseline, policies, settings = _setup_extended_twin()

    d_unk, a_unk, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-1",
            twin_snapshot_id="twin-ext-v1",
            idempotency_key="k-unk",
            target_resource_id="res-does-not-exist",
            operation="scale_replicas",
            justification="Unknown target",
            parameters=AgentActionParameters(replica_delta=1),
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=set(),
    )
    assert d_unk.outcome == "refused"
    assert d_unk.refusal_code == "UNKNOWN_RESOURCE"
    assert d_unk.verdict == "BLOCK"
    assert d_unk.execution_permitted is False
    assert a_unk.execution_permitted is False

    d_fail, a_fail, _ = fw.mediate(
        proposal=AgentProposal(
            agent_id="agent-1",
            twin_snapshot_id="twin-ext-v1",
            idempotency_key="k-sbx-fail",
            target_resource_id="res-api-gw-01",
            operation="scale_replicas",
            justification="Simulated sandbox fault",
            rehearsal_mode="simulate_failure",
            parameters=AgentActionParameters(replica_delta=1),
        ),
        baseline=baseline,
        policies=policies,
        settings=settings,
        seen_replay_keys=set(),
    )
    assert d_fail.outcome == "failed"
    assert d_fail.refusal_code == "SANDBOX_REHEARSAL_FAILED"
    assert d_fail.verdict == "BLOCK"
    assert d_fail.execution_permitted is False
    assert a_fail.execution_permitted is False


def test_safe_twin_firewall_client_with_mock_transport() -> None:
    seen_headers: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("Authorization"))
        if request.method == "GET" and request.url.path == "/api/v1/twins/graph":
            return httpx.Response(200, json={"snapshotId": "snap-mock-01"})
        if request.method == "POST" and request.url.path == "/api/v1/firewall/proposals":
            body = request.read().decode("utf-8")
            if "idem-conflict" in body:
                return httpx.Response(
                    409,
                    json={"error": {"code": "REPLAY_DETECTED", "message": "Duplicate key"}},
                )
            return httpx.Response(
                200,
                json={"proposalId": "prop-mock-1", "verdict": "AUTHORIZE", "executionPermitted": False},
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    with SafeTwinFirewallClient(
        base_url="http://127.0.0.1:8000",
        transport=transport,
        auth_token="test-token-123",
    ) as client:
        snap_id = client.get_current_snapshot_id()
        assert snap_id == "snap-mock-01"

        ok_resp = client.submit_proposal(
            AgentProposal(
                agent_id="sdk-agent",
                twin_snapshot_id=snap_id,
                idempotency_key="idem-ok",
                target_resource_id="res-api-gw-01",
                operation="scale_replicas",
                justification="SDK mock test",
                parameters=AgentActionParameters(replica_delta=2),
            )
        )
        assert ok_resp["verdict"] == "AUTHORIZE"
        assert ok_resp["executionPermitted"] is False

        with pytest.raises(httpx.HTTPStatusError, match="REPLAY_DETECTED"):
            client.submit_proposal(
                AgentProposal(
                    agent_id="sdk-agent",
                    twin_snapshot_id=snap_id,
                    idempotency_key="idem-conflict",
                    target_resource_id="res-api-gw-01",
                    operation="scale_replicas",
                    justification="SDK conflict test",
                    parameters=AgentActionParameters(replica_delta=2),
                )
            )

    assert all(h == "Bearer test-token-123" for h in seen_headers)
