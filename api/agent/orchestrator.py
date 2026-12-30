import json
import time
import uuid
from typing import Any
from groq import Groq

from api.agent.policy_gate import evaluate_policy
from api.agent.prompt_guard import screen_prompt
from api.agent.tools import TOOL_REGISTRY, TOOL_SCHEMAS
from api.config import get_settings
from api.schemas import PendingApproval, PolicyVerdict, TraceStep, TriageResponse
from api.security import sign_approval_token


def run_triage(incident: dict[str, Any], allow_cached_fallback: bool = True) -> TriageResponse:
    trace: list[TraceStep] = []
    step_num = 1
    total_tokens = 0
    t_start = time.perf_counter()

    payload_text = f"{incident['title']} {incident['description']}"
    safe, guard_reason, guard_meta = screen_prompt(payload_text)
    trace.append(
        TraceStep(
            step=step_num,
            stage="guardrail",
            message=guard_reason,
            data={"safe": safe, **guard_meta},
        )
    )
    step_num += 1

    if not safe:
        elapsed = int((time.perf_counter() - t_start) * 1000)
        return TriageResponse(
            incident_id=incident["id"],
            status="blocked",
            source="live_groq",
            model_used="prompt-guard",
            root_cause_summary="Incident payload was blocked by prompt-injection guardrails before tool execution.",
            total_latency_ms=elapsed,
            total_tokens=total_tokens,
            trace=trace,
        )

    settings = get_settings()
    api_key = settings.groq_api_key
    model_name = settings.groq_main_model

    if not api_key and allow_cached_fallback:
        return _cached_response(incident, trace, step_num, int((time.perf_counter() - t_start) * 1000))

    client = Groq(api_key=api_key)
    messages: list[dict[str, Any]] = [
        {
            "role": "system",
            "content": (
                "You are an incident triage agent. Inspect metrics, logs, and runbooks first. "
                "If a rollback is warranted, propose trigger_rollback with a pinned version; never invent forbidden tools."
            ),
        },
        {
            "role": "user",
            "content": f"Incident {incident['id']} ({incident['service']}): {incident['description']}",
        },
    ]

    try:
        for _ in range(3):
            t_call = time.perf_counter()
            resp = client.chat.completions.create(
                model=model_name,
                messages=messages,
                tools=TOOL_SCHEMAS,
                tool_choice="auto",
                temperature=0.2,
            )
            call_ms = int((time.perf_counter() - t_call) * 1000)
            usage = getattr(resp, "usage", None)
            step_tokens = getattr(usage, "total_tokens", 0) if usage else 0
            total_tokens += step_tokens

            msg = resp.choices[0].message
            tool_calls = getattr(msg, "tool_calls", None) or []

            if not tool_calls:
                trace.append(
                    TraceStep(
                        step=step_num,
                        stage="summary",
                        message="Completed triage analysis.",
                        latency_ms=call_ms,
                        tokens_used=step_tokens,
                    )
                )
                elapsed = int((time.perf_counter() - t_start) * 1000)
                return TriageResponse(
                    incident_id=incident["id"],
                    status="completed",
                    source="live_groq",
                    model_used=model_name,
                    root_cause_summary=msg.content or "No summary returned.",
                    total_latency_ms=elapsed,
                    total_tokens=total_tokens,
                    trace=trace,
                )

            messages.append(
                msg.model_dump()
                if hasattr(msg, "model_dump")
                else {
                    "role": "assistant",
                    "content": msg.content or "",
                    "tool_calls": [tc.model_dump() for tc in tool_calls],
                }
            )

            for tc in tool_calls:
                fn_name = tc.function.name
                args = json.loads(tc.function.arguments or "{}")
                trace.append(
                    TraceStep(step=step_num, stage="tool_call", message=f"Proposed {fn_name}", data=args)
                )
                step_num += 1

                decision = evaluate_policy(fn_name, args)
                trace.append(
                    TraceStep(
                        step=step_num,
                        stage="policy_gate",
                        message=f"{decision.verdict.value}: {decision.reason}",
                        data={"tool": fn_name, "risk": decision.risk_level},
                    )
                )
                step_num += 1

                if decision.verdict == PolicyVerdict.REQUIRE_APPROVAL:
                    approval_id = f"APR-{uuid.uuid4().hex[:8]}"
                    elapsed = int((time.perf_counter() - t_start) * 1000)
                    return TriageResponse(
                        incident_id=incident["id"],
                        status="pending_approval",
                        source="live_groq",
                        model_used=model_name,
                        root_cause_summary=f"Paused before executing '{fn_name}' on {incident['service']}.",
                        total_latency_ms=elapsed,
                        total_tokens=total_tokens,
                        trace=trace,
                        pending_approval=PendingApproval(
                            approval_id=approval_id,
                            tool_name=fn_name,
                            arguments=args,
                            reason=decision.reason,
                            risk_level="high",
                            approval_token=sign_approval_token(approval_id, fn_name, args),
                        ),
                    )

                if decision.verdict == PolicyVerdict.BLOCK:
                    tool_output = {"blocked": True, "reason": decision.reason}
                else:
                    fn = TOOL_REGISTRY.get(fn_name)
                    tool_output = fn(**args) if fn else {"error": "Tool not implemented"}

                trace.append(
                    TraceStep(step=step_num, stage="tool_result", message=f"Result from {fn_name}", data=tool_output)
                )
                step_num += 1
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(tool_output),
                    }
                )
    except Exception as exc:
        if allow_cached_fallback:
            return _cached_response(
                incident, trace, step_num, int((time.perf_counter() - t_start) * 1000), note=str(exc)
            )
        raise

    elapsed = int((time.perf_counter() - t_start) * 1000)
    return TriageResponse(
        incident_id=incident["id"],
        status="completed",
        source="live_groq",
        model_used=model_name,
        root_cause_summary="Max investigation steps reached; review trace for findings.",
        total_latency_ms=elapsed,
        total_tokens=total_tokens,
        trace=trace,
    )


def _cached_response(
    incident: dict[str, Any],
    trace: list[TraceStep],
    step_num: int,
    elapsed_ms: int,
    note: str | None = None,
) -> TriageResponse:
    trace.append(
        TraceStep(
            step=step_num,
            stage="summary",
            message="Served cached fallback trace (quota/key fallback).",
            data={"fallback_reason": note} if note else None,
        )
    )
    return TriageResponse(
        incident_id=incident["id"],
        status="completed",
        source="cached_demo",
        model_used="cached-fallback",
        root_cause_summary=f"Likely regression in {incident['service']} — verify logs and rollback if error rate persists.",
        total_latency_ms=elapsed_ms,
        total_tokens=0,
        trace=trace,
    )