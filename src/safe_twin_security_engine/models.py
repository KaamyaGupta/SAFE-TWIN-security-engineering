from __future__ import annotations

import ipaddress
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    model_validator,
)
from safe_twin_core_engine import EngineEvaluationResult, FidelityLevel

SafetyVerdict = Literal["AUTHORIZE", "REVIEW", "BLOCK"]
FirewallOutcome = Literal["evaluated", "refused", "failed"]
RehearsalStatus = Literal["passed", "failed", "timed_out"]
RehearsalMode = Literal["normal", "simulate_timeout", "simulate_failure"]

_OPERATION_ALLOWED_FIELDS: dict[str, frozenset[str]] = {
    "START": frozenset({"grace_period_sec"}),
    "START_SERVICE": frozenset({"grace_period_sec"}),
    "start_service": frozenset({"grace_period_sec"}),
    "STOP": frozenset({"grace_period_sec"}),
    "STOP_SERVICE": frozenset({"grace_period_sec"}),
    "stop_service": frozenset({"grace_period_sec"}),
    "drain_node": frozenset(),
    "RESTART": frozenset({"grace_period_sec"}),
    "RESTART_SERVICE": frozenset({"grace_period_sec"}),
    "restart_service": frozenset({"grace_period_sec"}),
    "SCALE": frozenset({"replica_delta"}),
    "SCALE_SERVICE": frozenset({"replica_delta"}),
    "scale_replicas": frozenset({"replica_delta"}),
    "UPDATE": frozenset(),
    "UPDATE_CONFIGURATION": frozenset(),
    "modify_sg_rule": frozenset({"cidr_block"}),
    "rotate_credentials": frozenset(),
    "update_iam_policy": frozenset(),
    "DELETE": frozenset({"force_flag"}),
    "DELETE_SERVICE": frozenset({"force_flag"}),
    "delete_resource": frozenset({"force_flag"}),
}


class AgentActionParameters(BaseModel):
    model_config = ConfigDict(extra="forbid")

    replica_delta: StrictInt | None = Field(default=None, ge=-50, le=50)
    cidr_block: StrictStr | None = Field(default=None, max_length=64)
    grace_period_sec: StrictInt | None = Field(default=None, ge=0, le=3600)
    force_flag: StrictBool = False


class AgentProposal(BaseModel):
    """Untrusted external AI agent proposal mediated by the Action Firewall."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(max_length=128)
    agent_role: str = Field(default="autonomous-operator", max_length=64)
    twin_snapshot_id: str = Field(max_length=128)
    idempotency_key: str = Field(max_length=128)
    correlation_id: str | None = Field(default=None, max_length=64)
    target_resource_id: str = Field(max_length=128)
    operation: str = Field(max_length=64)
    justification: str = Field(max_length=1000)
    dry_run_timeout_ms: int = Field(default=1500, ge=50, le=30000)
    max_fidelity: FidelityLevel = "F2"
    parameters: AgentActionParameters = Field(default_factory=AgentActionParameters)
    rehearsal_mode: RehearsalMode = "normal"

    @model_validator(mode="after")
    def validate_supplied_parameters(self) -> AgentProposal:
        allowed = _OPERATION_ALLOWED_FIELDS.get(self.operation)
        if allowed is None:
            return self
        supplied = self.parameters.model_fields_set
        forbidden = supplied - allowed
        if forbidden:
            raise ValueError(
                f"Operation '{self.operation}' does not permit parameter(s): "
                f"{', '.join(sorted(forbidden))}"
            )
        if "replica_delta" in supplied and (
            self.parameters.replica_delta is None or self.parameters.replica_delta == 0
        ):
            raise ValueError("replica_delta must be a nonzero integer in [-50, 50]")
        if "cidr_block" in supplied:
            cidr = self.parameters.cidr_block
            if cidr is None or not cidr.strip():
                raise ValueError("cidr_block must be a non-empty CIDR string")
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR block '{cidr}'") from exc
        if "grace_period_sec" in supplied and self.parameters.grace_period_sec is None:
            raise ValueError("grace_period_sec must be an integer in [0, 3600]")
        return self


class ResourceLimits(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    cpu_millicores: int = 500
    memory_mb: int = 256
    pids_limit: int = 64
    timeout_ms: int
    network_isolated: Literal[True] = True


class RehearsalPlan(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    plan_id: str
    steps: tuple[str, ...]
    resource_limits: ResourceLimits


class SandboxEvidence(BaseModel):
    """Structured synthetic rehearsal evidence (never claimed as an OS-level sandbox)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rehearsal_id: str
    isolation_status: Literal["synthetic_rehearsal_only"] = "synthetic_rehearsal_only"
    os_sandbox_available: Literal[False] = False
    isolation_notice: str = (
        "Synthetic action rehearsal only — NOT an OS-level gVisor/Firecracker sandbox; "
        "no arbitrary code or real infrastructure operations were executed."
    )
    status: RehearsalStatus
    duration_ms: int = Field(ge=0)
    plan: RehearsalPlan
    before_summary: dict[str, str | float | int]
    after_summary: dict[str, str | float | int]
    failure_reason: str | None = None


class FirewallStageRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    stage: Literal[
        "IDENTITY_ATTRIBUTION",
        "ACTION_VALIDATION",
        "SNAPSHOT_BINDING",
        "REPLAY_CHECK",
        "SANDBOX_REHEARSAL",
        "INTELLIGENCE_EVALUATION",
        "POLICY_ENFORCEMENT",
    ]
    status: Literal["passed", "refused", "failed", "skipped"]
    detail: str


class FirewallDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    proposal_id: str
    correlation_id: str
    action_digest: str
    request_digest: str
    server_principal: str
    agent_id: str
    self_reported_agent_role: str = "autonomous-operator"
    twin_snapshot_id: str
    submitted_operation: str
    normalized_action_kind: str | None = None
    outcome: FirewallOutcome
    verdict: SafetyVerdict
    execution_permitted: Literal[False] = False
    refusal_code: str | None = None
    reason: str
    timeline: tuple[FirewallStageRecord, ...]
    sandbox_evidence: SandboxEvidence | None = None
    evaluation_result: EngineEvaluationResult | None = None
    recorded_at: str


class FirewallAuditEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    audit_id: str
    recorded_at: str
    proposal_id: str
    correlation_id: str
    server_principal: str
    agent_id: str
    self_reported_agent_role: str = "autonomous-operator"
    target_resource_id: str
    operation: str
    normalized_action_kind: str | None = None
    action_digest: str
    request_digest: str
    outcome: FirewallOutcome
    verdict: SafetyVerdict
    execution_permitted: Literal[False] = False
    refusal_code: str | None = None
    simulation_id: str | None = None
