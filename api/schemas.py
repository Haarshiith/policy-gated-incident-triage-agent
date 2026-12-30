from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field


class PolicyVerdict(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


class Incident(BaseModel):
    id: str
    title: str
    service: str
    severity: Literal["low", "medium", "high", "critical"]
    description: str
    reported_at: str


class TriageRequest(BaseModel):
    incident_id: str | None = None
    custom_description: str | None = Field(default=None, max_length=1500)
    use_cached_fallback: bool = True


class ToolCallRequest(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class PolicyDecision(BaseModel):
    tool_name: str
    verdict: PolicyVerdict
    reason: str
    risk_level: Literal["low", "medium", "high", "critical"]


class TraceStep(BaseModel):
    step: int
    stage: Literal["guardrail", "reasoning", "tool_call", "policy_gate", "tool_result", "summary"]
    message: str
    latency_ms: int = 0
    tokens_used: int = 0
    data: dict[str, Any] | None = None


class PendingApproval(BaseModel):
    approval_id: str
    approval_token: str
    tool_name: str
    arguments: dict[str, Any]
    reason: str
    risk_level: Literal["high", "critical"]


class TriageResponse(BaseModel):
    incident_id: str
    status: Literal["completed", "pending_approval", "blocked"]
    source: Literal["live_groq", "cached_demo"]
    model_used: str
    root_cause_summary: str
    total_latency_ms: int
    total_tokens: int
    trace: list[TraceStep]
    pending_approval: PendingApproval | None = None


class ApprovalActionRequest(BaseModel):
    approval_id: str
    approval_token: str
    tool_name: str
    arguments: dict[str, Any]
    approved: bool