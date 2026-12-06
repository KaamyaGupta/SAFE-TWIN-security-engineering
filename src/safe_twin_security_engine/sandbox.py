from __future__ import annotations

import uuid

from safe_twin_core_engine import NormalizedAction, TwinResourceState

from .models import (
    RehearsalMode,
    RehearsalPlan,
    ResourceLimits,
    SandboxEvidence,
)


class SyntheticSandboxRehearsal:
    """Isolated synthetic action rehearsal (never executes arbitrary code or host commands)."""

    def rehearse(
        self,
        *,
        action: NormalizedAction,
        target: TwinResourceState,
        timeout_ms: int,
        mode: RehearsalMode = "normal",
    ) -> SandboxEvidence:
        rehearsal_id = f"sbx-{uuid.uuid4().hex[:8]}"
        limits = ResourceLimits(timeout_ms=timeout_ms)
        plan = RehearsalPlan(
            plan_id=f"plan-{rehearsal_id}",
            steps=(
                f"Mount read-only synthetic state for {target.id}",
                f"Dry-run normalized {action.action_kind.value} ({action.raw_operation})",
                "Capture bounded before/after state diff",
            ),
            resource_limits=limits,
        )
        before_summary: dict[str, str | float | int] = {
            "resourceId": target.id,
            "health": target.health,
            "lifecycle": target.lifecycle,
            "p99LatencyMs": target.p99_latency_ms,
            "errorRatePct": target.error_rate_pct,
        }

        if mode == "simulate_timeout" or timeout_ms < 100:
            return SandboxEvidence(
                rehearsal_id=rehearsal_id,
                status="timed_out",
                duration_ms=timeout_ms,
                plan=plan,
                before_summary=before_summary,
                after_summary=before_summary,
                failure_reason=f"Synthetic rehearsal exceeded timeout budget ({timeout_ms} ms).",
            )

        if mode == "simulate_failure":
            return SandboxEvidence(
                rehearsal_id=rehearsal_id,
                status="failed",
                duration_ms=45,
                plan=plan,
                before_summary=before_summary,
                after_summary=before_summary,
                failure_reason="Synthetic rehearsal aborted due to simulated runtime fault.",
            )

        after_summary: dict[str, str | float | int] = {
            "resourceId": target.id,
            "health": (
                "isolated"
                if action.action_kind.value in ("DELETE", "STOP")
                else target.health
            ),
            "lifecycle": (
                "deleted"
                if action.action_kind.value == "DELETE"
                else "stopped"
                if action.action_kind.value == "STOP"
                else "running"
            ),
            "p99LatencyMs": target.p99_latency_ms,
            "errorRatePct": target.error_rate_pct,
        }
        return SandboxEvidence(
            rehearsal_id=rehearsal_id,
            status="passed",
            duration_ms=35,
            plan=plan,
            before_summary=before_summary,
            after_summary=after_summary,
        )
