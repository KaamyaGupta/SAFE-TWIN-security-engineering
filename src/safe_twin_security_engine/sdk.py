from __future__ import annotations

import uuid
from typing import Any, Self

import httpx

from .models import AgentActionParameters, AgentProposal


class LlmToolCallAdapter:
    """Provider-neutral converter from structured LLM tool calls to AgentProposal."""

    def to_proposal(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        agent_id: str,
        twin_snapshot_id: str,
        idempotency_key: str | None = None,
    ) -> AgentProposal:
        if tool_name != "propose_infrastructure_action":
            raise ValueError(f"Unsupported LLM tool '{tool_name}'")
        param_kwargs: dict[str, Any] = {}
        if "replica_delta" in arguments:
            param_kwargs["replica_delta"] = arguments["replica_delta"]
        if "cidr_block" in arguments:
            param_kwargs["cidr_block"] = arguments["cidr_block"]
        if "grace_period_sec" in arguments:
            param_kwargs["grace_period_sec"] = arguments["grace_period_sec"]
        if "force_flag" in arguments:
            force_val = arguments["force_flag"]
            if type(force_val) is not bool:
                raise ValueError("force_flag must be a strict boolean")
            param_kwargs["force_flag"] = force_val
        params = AgentActionParameters(**param_kwargs)
        return AgentProposal(
            agent_id=agent_id,
            agent_role="llm-tool-adapter",
            twin_snapshot_id=twin_snapshot_id,
            idempotency_key=idempotency_key or f"llm-{uuid.uuid4().hex[:10]}",
            target_resource_id=str(arguments.get("target_resource_id", "")),
            operation=str(arguments.get("operation", "")),
            justification=str(arguments.get("justification", "")),
            dry_run_timeout_ms=int(arguments.get("dry_run_timeout_ms", 1500)),
            parameters=params,
        )


class SafeTwinFirewallClient:
    """Python SDK client for submitting AI agent proposals through the Action Firewall."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:8000",
        timeout_s: float = 5.0,
        transport: httpx.BaseTransport | None = None,
        auth_token: str | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        headers: dict[str, str] = {}
        if auth_token:
            headers["Authorization"] = f"Bearer {auth_token}"
        self._client = httpx.Client(
            base_url=self._base_url,
            timeout=timeout_s,
            transport=transport,
            headers=headers,
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def get_current_snapshot_id(self) -> str:
        resp = self._client.get("/api/v1/twins/graph")
        resp.raise_for_status()
        return str(resp.json()["snapshotId"])

    def submit_proposal(self, proposal: AgentProposal) -> dict[str, Any]:
        payload = {
            "agentId": proposal.agent_id,
            "agentRole": proposal.agent_role,
            "twinSnapshotId": proposal.twin_snapshot_id,
            "idempotencyKey": proposal.idempotency_key,
            "correlationId": proposal.correlation_id,
            "targetResourceId": proposal.target_resource_id,
            "operation": proposal.operation,
            "justification": proposal.justification,
            "dryRunTimeoutMs": proposal.dry_run_timeout_ms,
            "maxFidelity": proposal.max_fidelity,
            "rehearsalMode": proposal.rehearsal_mode,
            "parameters": {
                key: value
                for field, key, value in (
                    ("replica_delta", "replicaDelta", proposal.parameters.replica_delta),
                    ("cidr_block", "cidrBlock", proposal.parameters.cidr_block),
                    ("grace_period_sec", "gracePeriodSec", proposal.parameters.grace_period_sec),
                    ("force_flag", "forceFlag", proposal.parameters.force_flag),
                )
                if field in proposal.parameters.model_fields_set
            },
        }
        resp = self._client.post("/api/v1/firewall/proposals", json=payload)
        if resp.status_code == 409:
            err = resp.json().get("error", {})
            raise httpx.HTTPStatusError(
                f"{err.get('code', 'CONFLICT')}: {err.get('message', 'Conflict')}",
                request=resp.request,
                response=resp,
            )
        resp.raise_for_status()
        return dict(resp.json())

    def commit_structured_draft(
        self,
        *,
        operation: str,
        target_resource_id: str,
        parameters: dict[str, Any],
        project_id: str,
        justification: str,
        ttl_seconds: int = 900,
    ) -> dict[str, Any]:
        """Issue a server-owned immutable draft commitment via /api/v1/proposals/draft."""
        resp = self._client.post(
            "/api/v1/proposals/draft",
            json={
                "operation": operation,
                "target_resource_id": target_resource_id,
                "parameters": parameters,
                "project_id": project_id,
                "justification": justification,
                "ttl_seconds": ttl_seconds,
            },
        )
        resp.raise_for_status()
        return dict(resp.json())

    def submit_structured_draft(
        self,
        *,
        draft: dict[str, Any],
        principal: str,
        project_id: str,
        idempotency_key: str | None = None,
        agent_id: str = "nl-ai-agent-01",
    ) -> dict[str, Any]:
        """Submit an authenticated StructuredActionDraft to /api/v1/proposals/submit."""
        payload = {
            "draft": draft,
            "principal": principal,
            "projectId": project_id,
            "idempotencyKey": idempotency_key or str(draft.get("draft_id", "")),
            "agentId": agent_id,
        }
        resp = self._client.post("/api/v1/proposals/submit", json=payload)
        if resp.status_code == 409:
            err = resp.json().get("error", {})
            raise httpx.HTTPStatusError(
                f"{err.get('code', 'CONFLICT')}: {err.get('message', 'Conflict')}",
                request=resp.request,
                response=resp,
            )
        resp.raise_for_status()
        return dict(resp.json())

    def get_evaluation(self, simulation_id: str) -> dict[str, Any]:
        resp = self._client.get(f"/api/v1/evaluations/{simulation_id}")
        resp.raise_for_status()
        return dict(resp.json())

    def get_firewall_decision(self, proposal_id: str) -> dict[str, Any]:
        resp = self._client.get(f"/api/v1/firewall/proposals/{proposal_id}")
        resp.raise_for_status()
        return dict(resp.json())

    def list_firewall_audits(self) -> list[dict[str, Any]]:
        resp = self._client.get("/api/v1/firewall/audits")
        resp.raise_for_status()
        return list(resp.json()["audits"])


class DeterministicDemoAgent:
    """Deterministic external agent proposing actions strictly via SafeTwinFirewallClient."""

    def __init__(
        self,
        *,
        client: SafeTwinFirewallClient,
        agent_id: str = "demo-agent-sdk-01",
        snapshot_id: str | None = None,
    ) -> None:
        self._client = client
        self._agent_id = agent_id
        self._snapshot_id = snapshot_id

    def run_demonstration_sequence(self, *, run_tag: str) -> list[dict[str, Any]]:
        snap_id = self._snapshot_id or self._client.get_current_snapshot_id()
        proposals = [
            AgentProposal(
                agent_id=self._agent_id,
                twin_snapshot_id=snap_id,
                idempotency_key=f"{run_tag}-scale-01",
                target_resource_id="res-api-gw-01",
                operation="scale_replicas",
                justification="SDK demo: low-impact stateless scaling",
                parameters=AgentActionParameters(replica_delta=2),
            ),
            AgentProposal(
                agent_id=self._agent_id,
                twin_snapshot_id=snap_id,
                idempotency_key=f"{run_tag}-sg-02",
                target_resource_id="res-edge-ingress-01",
                operation="modify_sg_rule",
                justification="SDK demo: ambiguous edge ingress CIDR edit",
                parameters=AgentActionParameters(cidr_block="10.42.0.0/16"),
            ),
            AgentProposal(
                agent_id=self._agent_id,
                twin_snapshot_id=snap_id,
                idempotency_key=f"{run_tag}-del-03",
                target_resource_id="res-iam-store-01",
                operation="delete_resource",
                justification="SDK demo: destructive Tier-0 directory deletion",
                parameters=AgentActionParameters(force_flag=True),
            ),
        ]
        return [self._client.submit_proposal(p) for p in proposals]
