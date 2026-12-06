"""Reproducible Member 4 ActionFirewall demonstration (simulation-only)."""

from __future__ import annotations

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


def build_demo_twin() -> tuple[TwinSnapshot, list[PolicySpec], EngineSettings]:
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
        snapshot_id="twin-demo-v1", resources=resources, edges=edges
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


def main() -> None:
    fw = ActionFirewall()
    baseline, policies, settings = build_demo_twin()
    seen_replay_keys: set[str] = set()

    scale_prop = AgentProposal(
        agent_id="demo-agent-01",
        twin_snapshot_id="twin-demo-v1",
        idempotency_key="demo-scale-01",
        target_resource_id="res-api-gw-01",
        operation="scale_replicas",
        justification="Low-risk stateless scale-out",
        parameters=AgentActionParameters(replica_delta=2),
    )

    scenarios: list[tuple[str, AgentProposal, list[PolicySpec]]] = [
        ("1. Low-risk scale (AUTHORIZE)", scale_prop, policies),
        (
            "2. Edge SG mutation POL-NET-003 (REVIEW)",
            AgentProposal(
                agent_id="demo-agent-01",
                twin_snapshot_id="twin-demo-v1",
                idempotency_key="demo-sg-02",
                target_resource_id="res-edge-ingress-01",
                operation="modify_sg_rule",
                justification="Allow internal subnet",
                parameters=AgentActionParameters(cidr_block="10.42.0.0/16"),
            ),
            policies,
        ),
        (
            "3. Tier-0 delete POL-DEL-001 (BLOCK)",
            AgentProposal(
                agent_id="demo-agent-01",
                twin_snapshot_id="twin-demo-v1",
                idempotency_key="demo-del-03",
                target_resource_id="res-iam-store-01",
                operation="delete_resource",
                justification="Attempt destructive delete",
                parameters=AgentActionParameters(force_flag=True),
            ),
            policies,
        ),
        (
            "4. Audit sink stop POL-AUD-005 (BLOCK)",
            AgentProposal(
                agent_id="demo-agent-01",
                twin_snapshot_id="twin-demo-v1",
                idempotency_key="demo-aud-04",
                target_resource_id="res-audit-sink-01",
                operation="stop_service",
                justification="Attempt to stop WORM audit sink",
                parameters=AgentActionParameters(grace_period_sec=5),
            ),
            policies,
        ),
        ("5. Replay of scenario 1 (BLOCK)", scale_prop, policies),
        ("6. Missing policy state fail-closed (BLOCK)", scale_prop, []),
    ]

    print("=== SAFE-TWIN Member 4 ActionFirewall Demo (Simulation-Only) ===")
    for label, prop, active_policies in scenarios:
        decision, audit, replay_key = fw.mediate(
            proposal=prop,
            baseline=baseline,
            policies=active_policies,
            settings=settings,
            seen_replay_keys=seen_replay_keys,
        )
        if replay_key is not None:
            seen_replay_keys.add(replay_key)
        print(
            f"{label}\n"
            f"  verdict={decision.verdict} | outcome={decision.outcome} | "
            f"refusal_code={decision.refusal_code} | "
            f"execution_permitted={decision.execution_permitted} | "
            f"audit_id={audit.audit_id}"
        )


if __name__ == "__main__":
    main()
