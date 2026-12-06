from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime

from safe_twin_core_engine import (
    CoreEngine,
    EngineSettings,
    NormalizedAction,
    PolicySpec,
    SimulationEngineError,
    TwinSnapshot,
    normalize_action,
)
from safe_twin_core_engine.actions import _UNSET

from .models import (
    AgentProposal,
    FirewallAuditEntry,
    FirewallDecision,
    FirewallOutcome,
    FirewallStageRecord,
    SafetyVerdict,
    SandboxEvidence,
)
from .sandbox import SyntheticSandboxRehearsal


def compute_action_digest(proposal: AgentProposal) -> str:
    """Canonical digest of the proposed action target, operation, and parameters."""
    payload = json.dumps(
        {
            "target_resource_id": proposal.target_resource_id,
            "operation": proposal.operation,
            "parameters": proposal.parameters.model_dump(),
        },
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def compute_request_digest(
    *,
    proposal: AgentProposal,
    server_principal: str,
    policy_revision: str = "",
    settings_revision: str = "",
) -> str:
    """Complete request digest binding principal, snapshot, action, controls, and policy/settings."""
    payload = json.dumps(
        {
            "server_principal": server_principal,
            "self_reported_agent_id": proposal.agent_id,
            "twin_snapshot_id": proposal.twin_snapshot_id,
            "action_digest": compute_action_digest(proposal),
            "dry_run_timeout_ms": proposal.dry_run_timeout_ms,
            "max_fidelity": proposal.max_fidelity,
            "rehearsal_mode": proposal.rehearsal_mode,
            "policy_revision": policy_revision,
            "settings_revision": settings_revision,
        },
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class ActionFirewall:
    """Mandatory fail-closed mediation layer for external AI agent proposals."""

    def __init__(
        self,
        *,
        engine: CoreEngine | None = None,
        sandbox: SyntheticSandboxRehearsal | None = None,
    ) -> None:
        self._engine = engine or CoreEngine()
        self._sandbox = sandbox or SyntheticSandboxRehearsal()

    def mediate(
        self,
        *,
        proposal: AgentProposal,
        baseline: TwinSnapshot,
        policies: list[PolicySpec],
        settings: EngineSettings,
        seen_replay_keys: set[str],
        engine_available: bool = True,
        server_principal: str = "local-demo-principal",
        policy_revision: str = "",
        settings_revision: str = "",
        skip_replay_check: bool = False,
    ) -> tuple[FirewallDecision, FirewallAuditEntry, str | None]:
        """Mediate a proposal through identity, validation, snapshot, replay, sandbox, and evaluation."""
        proposal_id = f"prop-{uuid.uuid4().hex[:8]}"
        correlation_id = (proposal.correlation_id or "").strip() or str(uuid.uuid4())
        action_digest = compute_action_digest(proposal)
        request_digest = compute_request_digest(
            proposal=proposal,
            server_principal=server_principal,
            policy_revision=policy_revision,
            settings_revision=settings_revision,
        )
        now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        timeline: list[FirewallStageRecord] = []
        normalized_kind_str: str | None = None

        def _finish(
            *,
            outcome: FirewallOutcome,
            verdict: SafetyVerdict,
            refusal_code: str | None,
            reason: str,
            sandbox_ev: SandboxEvidence | None = None,
            eval_res: object = None,
            replay_key_to_record: str | None = None,
        ) -> tuple[FirewallDecision, FirewallAuditEntry, str | None]:
            from safe_twin_core_engine import EngineEvaluationResult

            typed_eval = eval_res if isinstance(eval_res, EngineEvaluationResult) else None
            decision = FirewallDecision(
                proposal_id=proposal_id,
                correlation_id=correlation_id,
                action_digest=action_digest,
                request_digest=request_digest,
                server_principal=server_principal,
                agent_id=proposal.agent_id,
                self_reported_agent_role=proposal.agent_role,
                twin_snapshot_id=proposal.twin_snapshot_id,
                submitted_operation=proposal.operation,
                normalized_action_kind=normalized_kind_str,
                outcome=outcome,
                verdict=verdict,
                execution_permitted=False,
                refusal_code=refusal_code,
                reason=reason,
                timeline=tuple(timeline),
                sandbox_evidence=sandbox_ev,
                evaluation_result=typed_eval,
                recorded_at=now,
            )
            audit = FirewallAuditEntry(
                audit_id=f"fwaud-{uuid.uuid4().hex[:8]}",
                recorded_at=now,
                proposal_id=proposal_id,
                correlation_id=correlation_id,
                server_principal=server_principal,
                agent_id=proposal.agent_id,
                self_reported_agent_role=proposal.agent_role,
                target_resource_id=proposal.target_resource_id,
                operation=proposal.operation,
                normalized_action_kind=normalized_kind_str,
                action_digest=action_digest,
                request_digest=request_digest,
                outcome=outcome,
                verdict=verdict,
                execution_permitted=False,
                refusal_code=refusal_code,
                simulation_id=typed_eval.simulation_id if typed_eval else None,
            )
            return decision, audit, replay_key_to_record

        # 1. Identity & Policy State Check (Fail Closed)
        if not proposal.agent_id.strip() or not proposal.idempotency_key.strip():
            timeline.append(
                FirewallStageRecord(
                    stage="IDENTITY_ATTRIBUTION",
                    status="refused",
                    detail="Missing agent_id or idempotency_key.",
                )
            )
            return _finish(
                outcome="refused",
                verdict="BLOCK",
                refusal_code="MISSING_IDENTITY",
                reason="Agent identity and idempotency_key are mandatory.",
            )
        if not policies:
            timeline.append(
                FirewallStageRecord(
                    stage="IDENTITY_ATTRIBUTION",
                    status="failed",
                    detail="Policy state unavailable; failing closed.",
                )
            )
            return _finish(
                outcome="failed",
                verdict="BLOCK",
                refusal_code="POLICY_STATE_UNAVAILABLE",
                reason="Governance policy state is empty; failing closed.",
            )
        timeline.append(
            FirewallStageRecord(
                stage="IDENTITY_ATTRIBUTION",
                status="passed",
                detail=(
                    f"Self-reported agent '{proposal.agent_id}' (role '{proposal.agent_role}', "
                    f"unauthenticated); bound to server principal '{server_principal}'."
                ),
            )
        )

        # 2. Target & Action Normalization / Validation
        target = baseline.resource_map().get(proposal.target_resource_id)
        if target is None:
            timeline.append(
                FirewallStageRecord(
                    stage="ACTION_VALIDATION",
                    status="refused",
                    detail=f"Unknown target resource '{proposal.target_resource_id}'.",
                )
            )
            return _finish(
                outcome="refused",
                verdict="BLOCK",
                refusal_code="UNKNOWN_RESOURCE",
                reason=f"Target resource '{proposal.target_resource_id}' not in twin.",
            )

        normalized: NormalizedAction
        try:
            param_fields = proposal.parameters.model_fields_set
            normalized = normalize_action(
                operation=proposal.operation,
                target=target,
                agent_id=proposal.agent_id,
                justification=proposal.justification,
                dry_run_timeout_ms=proposal.dry_run_timeout_ms,
                replica_delta=(
                    proposal.parameters.replica_delta
                    if "replica_delta" in param_fields
                    else _UNSET
                ),
                cidr_block=(
                    proposal.parameters.cidr_block
                    if "cidr_block" in param_fields
                    else _UNSET
                ),
                grace_period_sec=(
                    proposal.parameters.grace_period_sec
                    if "grace_period_sec" in param_fields
                    else _UNSET
                ),
                force_flag=(
                    proposal.parameters.force_flag
                    if "force_flag" in param_fields
                    else _UNSET
                ),
                supplied_fields=param_fields,
            )
        except SimulationEngineError as exc:
            timeline.append(
                FirewallStageRecord(
                    stage="ACTION_VALIDATION",
                    status="refused",
                    detail=exc.message,
                )
            )
            return _finish(
                outcome="refused",
                verdict="BLOCK",
                refusal_code=exc.code,
                reason=exc.message,
            )
        normalized_kind_str = normalized.action_kind.value
        timeline.append(
            FirewallStageRecord(
                stage="ACTION_VALIDATION",
                status="passed",
                detail=f"Normalized '{proposal.operation}' -> {normalized_kind_str}.",
            )
        )

        # 3. Digital Twin Snapshot Binding (Stale-State Detection)
        if proposal.twin_snapshot_id != baseline.snapshot_id:
            msg = (
                f"Stale snapshot binding '{proposal.twin_snapshot_id}'; "
                f"current baseline is '{baseline.snapshot_id}'."
            )
            timeline.append(
                FirewallStageRecord(
                    stage="SNAPSHOT_BINDING",
                    status="refused",
                    detail=msg,
                )
            )
            return _finish(
                outcome="refused",
                verdict="BLOCK",
                refusal_code="STALE_SNAPSHOT",
                reason=msg,
            )
        timeline.append(
            FirewallStageRecord(
                stage="SNAPSHOT_BINDING",
                status="passed",
                detail=f"Bound to current snapshot '{baseline.snapshot_id}'.",
            )
        )

        # 4. Duplicate & Replay Detection
        replay_key = f"{server_principal}:{proposal.idempotency_key}:{request_digest}"
        if not skip_replay_check and replay_key in seen_replay_keys:
            msg = f"Duplicate/replay request detected for idempotency_key '{proposal.idempotency_key}'."
            timeline.append(
                FirewallStageRecord(
                    stage="REPLAY_CHECK",
                    status="refused",
                    detail=msg,
                )
            )
            return _finish(
                outcome="refused",
                verdict="BLOCK",
                refusal_code="REPLAY_DETECTED",
                reason=msg,
            )
        timeline.append(
            FirewallStageRecord(
                stage="REPLAY_CHECK",
                status="passed",
                detail=(
                    "Atomic server-side reservation verified."
                    if skip_replay_check
                    else "Unique idempotency key and request digest verified."
                ),
            )
        )

        # 5. Sandbox Rehearsal Evidence
        sbx = self._sandbox.rehearse(
            action=normalized,
            target=target,
            timeout_ms=proposal.dry_run_timeout_ms,
            mode=proposal.rehearsal_mode,
        )
        if sbx.status != "passed":
            timeline.append(
                FirewallStageRecord(
                    stage="SANDBOX_REHEARSAL",
                    status="failed",
                    detail=sbx.failure_reason or f"Rehearsal {sbx.status}.",
                )
            )
            return _finish(
                outcome="failed",
                verdict="BLOCK",
                refusal_code="SANDBOX_REHEARSAL_FAILED",
                reason=sbx.failure_reason or "Sandbox rehearsal failed; failing closed.",
                sandbox_ev=sbx,
                replay_key_to_record=replay_key,
            )
        timeline.append(
            FirewallStageRecord(
                stage="SANDBOX_REHEARSAL",
                status="passed",
                detail=f"Synthetic rehearsal {sbx.rehearsal_id} passed in {sbx.duration_ms} ms.",
            )
        )

        # 6. Core Intelligence Engine Evaluation
        if not engine_available:
            timeline.append(
                FirewallStageRecord(
                    stage="INTELLIGENCE_EVALUATION",
                    status="failed",
                    detail="Core simulation engine unavailable; failing closed.",
                )
            )
            return _finish(
                outcome="failed",
                verdict="BLOCK",
                refusal_code="CORE_ENGINE_UNAVAILABLE",
                reason="Core simulation engine unavailable; failing closed.",
                sandbox_ev=sbx,
                replay_key_to_record=replay_key,
            )

        try:
            eval_settings = settings.model_copy(
                update={
                    "max_fidelity": proposal.max_fidelity,
                    "evaluation_budget_ms": proposal.dry_run_timeout_ms,
                }
            )
            eval_res = self._engine.evaluate(
                baseline=baseline,
                action=normalized,
                policies=policies,
                settings=eval_settings,
            )
        except SimulationEngineError as exc:
            timeline.append(
                FirewallStageRecord(
                    stage="INTELLIGENCE_EVALUATION",
                    status="failed",
                    detail=exc.message,
                )
            )
            return _finish(
                outcome="failed",
                verdict="BLOCK",
                refusal_code=exc.code,
                reason=exc.message,
                sandbox_ev=sbx,
                replay_key_to_record=replay_key,
            )

        timeline.append(
            FirewallStageRecord(
                stage="INTELLIGENCE_EVALUATION",
                status="passed",
                detail=(
                    f"Evaluated to {eval_res.provisional_verdict} at "
                    f"{eval_res.evaluation_budget.highest_fidelity_used} "
                    f"(blast={eval_res.expected_blast_radius_count})."
                ),
            )
        )

        # 7. Policy Enforcement (AUTHORIZE never grants execution)
        if eval_res.provisional_verdict == "BLOCK":
            timeline.append(
                FirewallStageRecord(
                    stage="POLICY_ENFORCEMENT",
                    status="refused",
                    detail="Policy or safety threshold triggered BLOCK; execution denied.",
                )
            )
            return _finish(
                outcome="refused",
                verdict="BLOCK",
                refusal_code="POLICY_BLOCK",
                reason=eval_res.summary,
                sandbox_ev=sbx,
                eval_res=eval_res,
                replay_key_to_record=replay_key,
            )

        timeline.append(
            FirewallStageRecord(
                stage="POLICY_ENFORCEMENT",
                status="passed",
                detail=(
                    f"Issued provisional {eval_res.provisional_verdict} "
                    "(execution_permitted=False)."
                ),
            )
        )
        return _finish(
            outcome="evaluated",
            verdict=eval_res.provisional_verdict,
            refusal_code=None,
            reason=eval_res.summary,
            sandbox_ev=sbx,
            eval_res=eval_res,
            replay_key_to_record=replay_key,
        )
