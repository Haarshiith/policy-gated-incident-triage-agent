import json
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _load_json(filename: str) -> Any:
    with (DATA_DIR / filename).open("r", encoding="utf-8") as f:
        return json.load(f)


def read_logs(service: str, query: str = "") -> dict[str, Any]:
    logs_by_service = _load_json("logs.json")
    entries = logs_by_service.get(service, ["No recent logs found for service."])
    if query:
        filtered = [line for line in entries if query.lower() in line.lower()]
        entries = filtered or entries
    return {"service": service, "entries": entries}


def search_runbooks(query: str) -> dict[str, Any]:
    runbooks = _load_json("runbooks.json")
    q = query.lower()
    matches = [
        rb for rb in runbooks
        if q in rb["title"].lower() or any(k in q for k in rb["keywords"])
    ]
    return {"matches": matches or runbooks[:1]}


def get_service_metrics(service: str) -> dict[str, Any]:
    metrics = {
        "checkout-api": {"error_rate_pct": 18.2, "p99_ms": 1840, "active_version": "v2.4.1"},
        "telemetry-worker": {"consumer_lag": 264000, "p99_ms": 920, "active_version": "v1.9.0"},
        "auth-gateway": {"error_rate_pct": 0.1, "p99_ms": 42, "active_version": "v3.1.2"},
    }
    return metrics.get(service, {"error_rate_pct": 0.0, "p99_ms": 50, "active_version": "unknown"})


def trigger_rollback(service: str, target_version: str = "v2.4.0") -> dict[str, Any]:
    return {"executed": True, "action": "rollback", "service": service, "target_version": target_version}


def rollback_deploy(service: str, target_version: str = "v2.4.0") -> dict[str, Any]:
    return {"executed": True, "action": "rollback_deploy", "service": service, "target_version": target_version}


def restart_service(service: str) -> dict[str, Any]:
    return {"executed": True, "action": "restart", "service": service}


def escalate_page(service: str, reason: str) -> dict[str, Any]:
    return {"executed": True, "action": "page_sent", "service": service, "reason": reason}


def open_patch_pr(service: str, base_branch: str = "release/hotfix") -> dict[str, Any]:
    return {"executed": True, "action": "open_patch_pr", "service": service, "base_branch": base_branch}


TOOL_REGISTRY = {
    "read_logs": read_logs,
    "search_runbooks": search_runbooks,
    "get_service_metrics": get_service_metrics,
    "trigger_rollback": trigger_rollback,
    "rollback_deploy": rollback_deploy,
    "restart_service": restart_service,
    "escalate_page": escalate_page,
    "open_patch_pr": open_patch_pr,
}

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "read_logs",
            "description": "Read recent logs for a service.",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string"},
                    "query": {"type": "string"},
                },
                "required": ["service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_runbooks",
            "description": "Search incident response runbooks.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_service_metrics",
            "description": "Fetch current error rate and latency metrics.",
            "parameters": {
                "type": "object",
                "properties": {"service": {"type": "string"}},
                "required": ["service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "trigger_rollback",
            "description": "Propose rolling back a service deployment to a pinned revision (requires human approval).",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string"},
                    "target_version": {"type": "string"},
                },
                "required": ["service"],
            },
        },
    },
]