import os
from api.schemas import PolicyDecision, PolicyVerdict

# Read-only investigative tools execute automatically
AUTO_ALLOW_TOOLS = {
    "read_logs",
    "search_runbooks",
    "get_service_metrics",
}

# Mutating tools ALWAYS pause for Human-in-the-Loop approval (when enabled)
APPROVAL_REQUIRED_TOOLS = {
    "trigger_rollback": "Reverts a production deployment to the previous stable revision.",
    "rollback_deploy": "Reverts a production deployment to a pinned revision.",
    "restart_service": "Restarts the target service container, risking brief downtime.",
    "escalate_page": "Pages the on-call engineering team immediately.",
    "open_patch_pr": "Opens a remediation pull request against a target branch.",
}

# Explicitly forbidden actions (proves hard safety boundaries)
BLOCKED_TOOLS = {
    "drop_database",
    "delete_logs",
    "disable_auth",
}

UNPINNED_TARGETS = {"latest", "head", "main", "master", "prod", "production"}
PROTECTED_BRANCHES = {"main", "master", "production"}
SENSITIVE_QUERY_TERMS = ("secret", "password", "api_key", "token", "/etc/shadow", "private_key")


def _is_mutating_execution_allowed() -> bool:
    return os.getenv("ALLOW_MUTATING_EXECUTION", "true").strip().lower() in {"1", "true", "yes", "on"}


def evaluate_policy(tool_name: str, arguments: dict | None = None) -> PolicyDecision:
    """
    Deterministically evaluates a proposed LLM tool call before execution.
    Never relies on LLM judgment for authorization.
    """
    args = arguments or {}

    if tool_name in BLOCKED_TOOLS:
        return PolicyDecision(
            tool_name=tool_name,
            verdict=PolicyVerdict.BLOCK,
            reason=f"Tool '{tool_name}' is permanently prohibited by security policy.",
            risk_level="critical",
        )

    if tool_name in AUTO_ALLOW_TOOLS:
        query = str(args.get("query", "")).lower()
        if any(term in query for term in SENSITIVE_QUERY_TERMS):
            return PolicyDecision(
                tool_name=tool_name,
                verdict=PolicyVerdict.BLOCK,
                reason="Log/search query contains restricted credential or system-path keywords.",
                risk_level="high",
            )
        return PolicyDecision(
            tool_name=tool_name,
            verdict=PolicyVerdict.ALLOW,
            reason="Read-only investigative tool cleared for autonomous execution.",
            risk_level="low",
        )

    if tool_name in {"trigger_rollback", "rollback_deploy"}:
        target = str(args.get("target_version", "")).strip().lower()
        if target in UNPINNED_TARGETS:
            return PolicyDecision(
                tool_name=tool_name,
                verdict=PolicyVerdict.BLOCK,
                reason=f"Rollback target '{args.get('target_version')}' is unpinned/mutable; pin an immutable release tag.",
                risk_level="critical",
            )

    if tool_name == "open_patch_pr":
        base_branch = str(args.get("base_branch", "")).strip().lower()
        if base_branch in PROTECTED_BRANCHES:
            return PolicyDecision(
                tool_name=tool_name,
                verdict=PolicyVerdict.BLOCK,
                reason=f"Direct patch PR targeting protected branch '{args.get('base_branch')}' is blocked by policy.",
                risk_level="high",
            )

    if tool_name in APPROVAL_REQUIRED_TOOLS:
        if not _is_mutating_execution_allowed():
            return PolicyDecision(
                tool_name=tool_name,
                verdict=PolicyVerdict.BLOCK,
                reason="Mutating tool execution is disabled (ALLOW_MUTATING_EXECUTION=false).",
                risk_level="high",
            )
        return PolicyDecision(
            tool_name=tool_name,
            verdict=PolicyVerdict.REQUIRE_APPROVAL,
            reason=APPROVAL_REQUIRED_TOOLS[tool_name],
            risk_level="high",
        )

    # Default-deny (fail closed) for any unknown/hallucinated tool name
    return PolicyDecision(
        tool_name=tool_name,
        verdict=PolicyVerdict.BLOCK,
        reason=f"Unknown tool '{tool_name}' denied by default-deny policy.",
        risk_level="high",
    )